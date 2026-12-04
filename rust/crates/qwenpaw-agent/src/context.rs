//! Context window strategies: native compaction, tool-result pruning & offloading,
//! decision-model compaction, 3-stage overflow recovery, and SQLite-backed
//! Scroll (`ScrollHistoryStore`, `EvictionIndex`, `ContinuationSummary`, `ScrollContextManager`).
//!
//! Mirrors `src/qwenpaw/agents/context/` and `src/qwenpaw/agents/{middlewares,offloader}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use qwenpaw_config::{DecisionCompactConfig, LightContextConfig, ToolResultPruningConfig};
use qwenpaw_types::constants::{
    MEDIA_UNSUPPORTED_PLACEHOLDER, QWENPAW_MESSAGE_TAG_KEY, SCROLL_MEMORY_MESSAGE_TAG,
    SYNTHETIC_USER_MESSAGE_TAGS, TRUNCATION_NOTICE_MARKER,
};
use qwenpaw_types::{ContentBlock, Message, MessageType, QwenPawError, Result, Role, RunStatus};
use qwenpaw_utils::{
    estimate_data_url_tokens, estimate_inline_media_tokens, estimate_tokens, iter_data_url_spans,
    write_bytes_atomic, EstimatedTokenCounter, AUDIO_FALLBACK_TOKENS, DEFAULT_ESTIMATE_DIVISOR,
    FILE_FALLBACK_TOKENS, IMAGE_FALLBACK_TOKENS, VIDEO_FALLBACK_TOKENS,
};
use regex::Regex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::types::{
    CompactionResult, ContextManager, HistoryArchive, HistoryRecord, HistorySearchHit,
    NewHistoryTurn,
};

// ---------------------------------------------------------------------------
// Shared Constants
// ---------------------------------------------------------------------------

pub const DECISION_COMPACTED_META_KEY: &str = "qwenpaw_decision_compacted";
pub const TRUNCATION_META_KEY: &str = "qwenpaw_truncation";
pub const TOOL_RESULT_META_KEY: &str = "qwenpaw_tool_result_metadata";

pub const DEFAULT_TOOL_RESULT_MAX_BYTES: usize = 50 * 1024;
pub const MAX_TRUNCATION_NOTICE_BYTES: usize = 1024;

pub const _TIER_CAP: usize = 10;
pub const _HEADLINE_VIEW_CHARS: usize = 400;

const _FOLD_MARK: &str = "[scroll folded]";
const _RECALL_FOLD_MARK: &str = "[scroll recall folded]";
const _PRE_TRIM_MIN_CHARS: usize = 200;
const _PROTECTED_RECENT_TOOL_RESULTS: usize = 5;
const _OUTPUT_RESERVE_RATIO: f64 = 0.05;
const _MAX_OUTPUT_RESERVE_TOKENS: usize = 4096;
const _HEADLINE_MAX_CHARS: usize = 2000;
const _SUMMARY_HARD_MAX_CHARS: usize = 16_000;
const _RECALL_TOOL_NAMES: &[&str] = &["recall_history_python", "recall_history"];

// ---------------------------------------------------------------------------
// Token Estimation & Message Introspection Helpers
// ---------------------------------------------------------------------------

/// Estimate token usage of a single [`Message`] using `qwenpaw_utils` heuristics.
pub fn estimate_message_tokens(msg: &Message, divisor: f64) -> usize {
    let counter =
        EstimatedTokenCounter::new(divisor).unwrap_or_else(|_| EstimatedTokenCounter::default());
    let mut total = 4usize; // role + framing overhead

    for block in &msg.content {
        total = total.saturating_add(estimate_block_tokens(block, &counter));
    }
    total
}

fn estimate_block_tokens(block: &ContentBlock, counter: &EstimatedTokenCounter) -> usize {
    match block {
        ContentBlock::Text(t) => estimate_text_with_embedded_media(&t.text, counter),
        ContentBlock::Refusal(r) => counter.count(&r.refusal),
        ContentBlock::Image(img) => img
            .image_url
            .as_deref()
            .and_then(estimate_data_url_tokens)
            .unwrap_or(IMAGE_FALLBACK_TOKENS),
        ContentBlock::Audio(aud) => aud
            .data
            .as_deref()
            .map(|d| {
                let mt = aud
                    .format
                    .as_deref()
                    .map(|f| format!("audio/{f}"))
                    .unwrap_or_else(|| "audio/wav".to_string());
                estimate_inline_media_tokens(&mt, d)
            })
            .unwrap_or(AUDIO_FALLBACK_TOKENS),
        ContentBlock::Video(_) => VIDEO_FALLBACK_TOKENS,
        ContentBlock::File(_) => FILE_FALLBACK_TOKENS,
        ContentBlock::Data(d) => estimate_data_value_tokens(&d.data, counter),
        ContentBlock::Unknown(v) => estimate_data_value_tokens(v, counter),
    }
}

fn estimate_text_with_embedded_media(text: &str, counter: &EstimatedTokenCounter) -> usize {
    let spans = iter_data_url_spans(text);
    if spans.is_empty() {
        return counter.count(text);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut cursor = 0usize;
    let mut total = 0usize;
    for span in spans {
        if span.start > cursor && span.start <= chars.len() {
            let plain: String = chars[cursor..span.start].iter().collect();
            total = total.saturating_add(counter.count(&plain));
        }
        total = total.saturating_add(estimate_inline_media_tokens(
            &span.media_type,
            &span.payload,
        ));
        cursor = span.end.min(chars.len());
    }
    if cursor < chars.len() {
        let tail: String = chars[cursor..].iter().collect();
        total = total.saturating_add(counter.count(&tail));
    }
    total
}

fn estimate_data_value_tokens(value: &Value, counter: &EstimatedTokenCounter) -> usize {
    if let Some(obj) = value.as_object() {
        if let Some(source) = obj.get("source").and_then(Value::as_object) {
            if source.get("type").and_then(Value::as_str) == Some("base64") {
                if let Some(data) = source.get("data").and_then(Value::as_str) {
                    let mt = source
                        .get("media_type")
                        .and_then(Value::as_str)
                        .unwrap_or("application/octet-stream");
                    return estimate_inline_media_tokens(mt, data);
                }
            }
        }
        if let Some(output) = obj.get("output") {
            let call_meta = obj
                .get("name")
                .and_then(Value::as_str)
                .map(|n| counter.count(n))
                .unwrap_or(0);
            return call_meta + estimate_data_value_tokens(output, counter);
        }
    } else if let Some(arr) = value.as_array() {
        return arr
            .iter()
            .map(|item| estimate_data_value_tokens(item, counter))
            .sum();
    } else if let Some(s) = value.as_str() {
        return estimate_text_with_embedded_media(s, counter);
    }
    counter.count(&value.to_string())
}

/// Estimate total token usage across a slice of [`Message`]s.
pub fn estimate_messages_tokens(messages: &[Message], divisor: f64) -> usize {
    messages
        .iter()
        .map(|m| estimate_message_tokens(m, divisor))
        .sum()
}

fn message_tag(msg: &Message) -> Option<&str> {
    msg.metadata
        .as_ref()
        .and_then(|m| m.get(QWENPAW_MESSAGE_TAG_KEY))
        .and_then(Value::as_str)
}

fn is_synthetic_continuation(msg: &Message) -> bool {
    message_tag(msg).is_some_and(|tag| SYNTHETIC_USER_MESSAGE_TAGS.contains(&tag))
}

fn is_scroll_memory_message(msg: &Message) -> bool {
    message_tag(msg) == Some(SCROLL_MEMORY_MESSAGE_TAG)
}

fn is_real_user_message(msg: &Message) -> bool {
    msg.role == Some(Role::User)
        && !is_synthetic_continuation(msg)
        && !is_scroll_memory_message(msg)
}

fn extract_tool_calls(msg: &Message) -> Vec<(String, String, Value)> {
    let mut calls = Vec::new();
    let is_call_msg = matches!(
        msg.r#type,
        MessageType::FunctionCall | MessageType::PluginCall | MessageType::McpToolCall
    );
    for block in &msg.content {
        if let ContentBlock::Data(d) = block {
            if let Some(obj) = d.data.as_object() {
                let has_output = obj.contains_key("output");
                let kind_call = obj.get("type").and_then(Value::as_str) == Some("tool_call")
                    || obj.get("type").and_then(Value::as_str) == Some("tool_use")
                    || (obj.contains_key("arguments") && !has_output)
                    || (is_call_msg && !has_output);
                if kind_call {
                    let call_id = obj
                        .get("call_id")
                        .or_else(|| obj.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let name = obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = obj
                        .get("arguments")
                        .or_else(|| obj.get("input"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    calls.push((call_id, name, args));
                }
            }
        }
    }
    calls
}

fn is_tool_result_msg(msg: &Message) -> bool {
    msg.role == Some(Role::Tool)
        || matches!(
            msg.r#type,
            MessageType::FunctionCallOutput
                | MessageType::PluginCallOutput
                | MessageType::McpToolCallOutput
        )
}

fn extract_tool_result_call_ids(msg: &Message) -> Vec<String> {
    let mut ids = Vec::new();
    for block in &msg.content {
        if let ContentBlock::Data(d) = block {
            if let Some(cid) = d
                .data
                .get("call_id")
                .or_else(|| d.data.get("id"))
                .and_then(Value::as_str)
            {
                if !cid.is_empty() {
                    ids.push(cid.to_string());
                }
            }
        }
    }
    if ids.is_empty() && is_tool_result_msg(msg) {
        if let Some(cid) = msg.extra.get("tool_call_id").and_then(Value::as_str) {
            if !cid.is_empty() {
                ids.push(cid.to_string());
            }
        }
    }
    ids
}

fn block_has_inline_media(block: &ContentBlock) -> bool {
    match block {
        ContentBlock::Image(img) => img
            .image_url
            .as_deref()
            .is_some_and(|u| u.to_ascii_lowercase().starts_with("data:")),
        ContentBlock::Audio(a) => a.data.as_deref().is_some_and(|d| !d.is_empty()),
        ContentBlock::Data(d) => data_value_has_inline_media(&d.data),
        _ => false,
    }
}

fn data_value_has_inline_media(value: &Value) -> bool {
    if let Some(obj) = value.as_object() {
        if let Some(source) = obj.get("source").and_then(Value::as_object) {
            if source.get("type").and_then(Value::as_str) == Some("base64")
                && source
                    .get("data")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                return true;
            }
        }
        if let Some(output) = obj.get("output") {
            return data_value_has_inline_media(output);
        }
    } else if let Some(arr) = value.as_array() {
        return arr.iter().any(data_value_has_inline_media);
    }
    false
}

/// Remove tool-result messages whose matching tool call was evicted from `messages`.
pub fn remove_unpaired_tool_messages(messages: Vec<Message>) -> Vec<Message> {
    let mut seen_call_ids: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        for (cid, _, _) in extract_tool_calls(&msg) {
            if !cid.is_empty() {
                seen_call_ids.insert(cid);
            }
        }
        if is_tool_result_msg(&msg) {
            let result_ids = extract_tool_result_call_ids(&msg);
            if !result_ids.is_empty() && result_ids.iter().all(|id| !seen_call_ids.contains(id)) {
                continue;
            }
        }
        out.push(msg);
    }
    out
}

/// Find the starting index of the active user turn (the latest real `Role::User` message).
fn active_turn_start_index(messages: &[Message]) -> usize {
    for (idx, msg) in messages.iter().enumerate().rev() {
        if is_real_user_message(msg) {
            return idx;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// Headline Extraction & Streaming Display Filter (`scroll/serialize.py`)
// ---------------------------------------------------------------------------

fn headline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?m)^[ \t]*(?:<!--)?[ \t]*[⟦〚][ \t]*(.+?)[ \t]*[⟧〛][ \t]*(?:-->)?[ \t]*$")
            .expect("valid headline regex")
    })
}

fn trailing_headline_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:<!--[ \t]*[⟦〚]|(?:^|\n)[ \t]*[⟦〚])[^\r\n]*$")
            .expect("valid trailing headline regex")
    })
}

fn legacy_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<!--\s*[⟦〚]").expect("valid legacy start regex"))
}

fn plain_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|\n)[ \t]*[⟦〚]").expect("valid plain start regex"))
}

fn legacy_close_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[⟧〛]\s*-->").expect("valid legacy close regex"))
}

fn plain_close_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[⟧〛]").expect("valid plain close regex"))
}

fn multi_blank_lines_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\n{3,}").expect("valid blank line regex"))
}

/// Extract a valid `⟦ ... ⟧` or `〚 ... 〛` headline line from model output.
pub fn extract_headline(text: &str) -> Option<String> {
    let caps = headline_re().captures(text)?;
    let inner = caps.get(1)?.as_str().trim();
    if inner.is_empty() {
        return None;
    }
    Some(inner.chars().take(_HEADLINE_MAX_CHARS).collect())
}

/// Strip complete or malformed trailing Scroll headline protocol lines for display.
pub fn strip_headline(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let span = headline_re()
        .captures(text)
        .and_then(|caps| {
            let inner = caps.get(1)?.as_str().trim();
            if inner.is_empty() {
                None
            } else {
                caps.get(0).map(|m| (m.start(), m.end()))
            }
        })
        .or_else(|| {
            trailing_headline_re()
                .find(text)
                .map(|m| (m.start(), m.end()))
        });

    let Some((start, end)) = span else {
        return text.to_string();
    };
    let mut cleaned = String::with_capacity(text.len());
    cleaned.push_str(&text[..start]);
    cleaned.push_str(&text[end..]);
    multi_blank_lines_re()
        .replace_all(&cleaned, "\n\n")
        .trim()
        .to_string()
}

/// Per-stream state for stripping chunked `⟦ ... ⟧` headline markers across deltas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadlineDeltaState {
    pub pending: String,
    pub suppressing: bool,
    pub legacy_comment: bool,
}

fn possible_legacy_start_prefix(value: &str) -> bool {
    let marker = "<!--";
    if value.len() < marker.len() {
        marker.starts_with(value)
    } else {
        value.starts_with(marker) && value[marker.len()..].trim().is_empty()
    }
}

fn possible_legacy_close_prefix(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '⟧' && first != '〛' {
        return false;
    }
    let suffix = chars.as_str().trim_start();
    "-->".starts_with(suffix)
}

/// Strip headline markers incrementally from streamed assistant text deltas.
pub fn strip_headline_delta(chunk: &str, state: &mut HeadlineDeltaState) -> String {
    let mut text = String::with_capacity(state.pending.len() + chunk.len());
    text.push_str(&state.pending);
    text.push_str(chunk);
    state.pending.clear();

    let mut visible = String::new();
    let mut pos = 0usize;

    while pos < text.len() {
        let rest = &text[pos..];
        if state.suppressing {
            let close_match = if state.legacy_comment {
                legacy_close_re().find(rest)
            } else {
                plain_close_re().find(rest)
            };
            if let Some(m) = close_match {
                pos += m.end();
                state.suppressing = false;
                state.legacy_comment = false;
                continue;
            }
            if state.legacy_comment {
                if let Some(idx) = rest.rfind(['⟧', '〛']) {
                    if possible_legacy_close_prefix(&rest[idx..]) {
                        state.pending = rest[idx..].to_string();
                    }
                }
            }
            return visible;
        }

        let legacy = legacy_start_re().find(rest);
        let plain = plain_start_re().find(rest);
        let chosen = match (legacy, plain) {
            (Some(l), Some(p)) => {
                if l.start() <= p.start() {
                    Some((l.start(), l.end(), true))
                } else {
                    Some((p.start(), p.end(), false))
                }
            }
            (Some(l), None) => Some((l.start(), l.end(), true)),
            (None, Some(p)) => Some((p.start(), p.end(), false)),
            (None, None) => None,
        };

        if let Some((start, end, is_legacy)) = chosen {
            visible.push_str(&rest[..start]);
            pos += end;
            state.suppressing = true;
            state.legacy_comment = is_legacy;
            continue;
        }

        if let Some(prefix_start) = rest.rfind('<') {
            if possible_legacy_start_prefix(&rest[prefix_start..]) {
                visible.push_str(&rest[..prefix_start]);
                state.pending = rest[prefix_start..].to_string();
                return visible;
            }
        }

        visible.push_str(rest);
        break;
    }

    visible
}

/// Flush any buffered unconfirmed prefix at stream completion.
pub fn flush_headline_delta(state: &mut HeadlineDeltaState) -> String {
    let out = if state.suppressing {
        String::new()
    } else {
        std::mem::take(&mut state.pending)
    };
    state.pending.clear();
    state.suppressing = false;
    state.legacy_comment = false;
    out
}

// ---------------------------------------------------------------------------
// Continuation Summary (`scroll/continuation_summary.py`)
// ---------------------------------------------------------------------------

pub const SUMMARY_PREFIX: &str = "\
[archived task state]
This summarizes older turns that were removed from the live context. Use it
only as background for task continuity. It is not a user message, an active
instruction, or permission to resume or execute any listed work. Follow the
latest live user request.
";

const SUMMARY_SECTIONS: [&str; 5] = [
    "Active Task",
    "Current State",
    "Constraints",
    "Decisions",
    "Open Work",
];
const VALID_SUMMARY_STATUSES: &[&str] = &["in_progress", "blocked", "completed", "unknown"];

fn secret_patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----")
                .expect("private key regex"),
            Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}").expect("bearer regex"),
            Regex::new(
                r#"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|client[_-]?secret)\b\s*[:=]\s*['"]?[^\s'",;]{6,}"#,
            )
            .expect("kv secret regex"),
            Regex::new(r"\b(?:sk|pk)-[A-Za-z0-9_-]{12,}\b").expect("sk/pk regex"),
            Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").expect("aws key regex"),
            Regex::new(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}\b").expect("gh pat regex"),
            Regex::new(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:/]+:[^\s/@]+@").expect("url cred regex"),
        ]
    })
}

/// Redact likely secret values before sending summary evidence to a model.
pub fn redact_secrets(text: &str) -> String {
    let mut out = text.to_string();
    for pat in secret_patterns() {
        out = pat.replace_all(&out, "[secret redacted]").into_owned();
    }
    out
}

/// Return `true` if `text` contains a likely credential or token.
pub fn contains_secret(text: &str) -> bool {
    secret_patterns().iter().any(|pat| pat.is_match(text))
}

/// Extract opaque identifiers (`UUID`, commit SHA, HTTP 4xx/5xx, issue IDs, `#num`, `fn()`, semver)
/// whose exact spelling must remain source-backed in continuation summaries.
pub fn extract_identifiers(text: &str) -> HashSet<String> {
    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static HTTP_RE: OnceLock<Regex> = OnceLock::new();
    static ERRCODE_RE: OnceLock<Regex> = OnceLock::new();
    static ISSUE_RE: OnceLock<Regex> = OnceLock::new();
    static HASH_NUM_RE: OnceLock<Regex> = OnceLock::new();
    static FN_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static SEMVER_RE: OnceLock<Regex> = OnceLock::new();

    let uuid_re = UUID_RE.get_or_init(|| {
        Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b").unwrap()
    });
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"[0-9a-fA-F]{7,40}").unwrap());
    let http_re = HTTP_RE.get_or_init(|| Regex::new(r"\b(?:HTTP\s*)?[45]\d{2}\b").unwrap());
    let errcode_re = ERRCODE_RE.get_or_init(|| Regex::new(r"\b[A-Z]\d{3,5}\b").unwrap());
    let issue_re = ISSUE_RE.get_or_init(|| Regex::new(r"\b[A-Z][A-Z0-9_]*-\d+\b").unwrap());
    let hash_num_re = HASH_NUM_RE.get_or_init(|| Regex::new(r"#[1-9]\d*\b").unwrap());
    let fn_call_re =
        FN_CALL_RE.get_or_init(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_.]*\(\)").unwrap());
    let semver_re = SEMVER_RE
        .get_or_init(|| Regex::new(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9_.-]+)?\b").unwrap());

    let mut out = HashSet::new();
    for m in uuid_re.find_iter(text) {
        out.insert(m.as_str().to_string());
    }
    for m in hex_re.find_iter(text) {
        let prev_ok = m.start() == 0
            || !text[..m.start()]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let next_ok = m.end() == text.len()
            || !text[m.end()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let s = m.as_str();
        if prev_ok
            && next_ok
            && s.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F'))
            && s.chars().any(|c| c.is_ascii_digit())
        {
            out.insert(s.to_string());
        }
    }
    for m in http_re.find_iter(text) {
        out.insert(m.as_str().to_string());
    }
    for m in errcode_re.find_iter(text) {
        out.insert(m.as_str().to_string());
    }
    for m in issue_re.find_iter(text) {
        out.insert(m.as_str().to_string());
    }
    for m in hash_num_re.find_iter(text) {
        let prev_ok = m.start() == 0
            || !text[..m.start()]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if prev_ok {
            out.insert(m.as_str().to_string());
        }
    }
    for m in fn_call_re.find_iter(text) {
        out.insert(m.as_str().to_string());
    }
    for m in semver_re.find_iter(text) {
        let prev_ok = m.start() == 0
            || !text[..m.start()]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if prev_ok {
            out.insert(m.as_str().to_string());
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummarySource {
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(default)]
    pub lo: Option<i64>,
    #[serde(default)]
    pub hi: Option<i64>,
    #[serde(default)]
    pub value: Option<String>,
}

impl SummarySource {
    pub fn seq(lo: i64, hi: i64) -> Self {
        Self {
            source_type: "seq".to_string(),
            lo: Some(lo),
            hi: Some(hi),
            value: None,
        }
    }

    pub fn render(&self) -> String {
        if self.source_type == "seq" {
            if let Some(lo) = self.lo {
                let hi = self.hi.unwrap_or(lo);
                return if hi == lo {
                    format!("[seq:{lo}]")
                } else {
                    format!("[seq:{lo}-{hi}]")
                };
            }
        }
        format!(
            "[{}:{}]",
            self.source_type,
            self.value.as_deref().unwrap_or("")
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryItem {
    pub text: String,
    #[serde(default)]
    pub sources: Vec<SummarySource>,
}

impl SummaryItem {
    pub fn render(&self) -> String {
        format!("- {}", self.text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuationSummary {
    pub covered_seq: (i64, i64),
    pub active_task: String,
    pub status: String,
    #[serde(default)]
    pub current_state: Vec<SummaryItem>,
    #[serde(default)]
    pub constraints: Vec<SummaryItem>,
    #[serde(default)]
    pub decisions: Vec<SummaryItem>,
    #[serde(default)]
    pub open_work: Vec<SummaryItem>,
    #[serde(default = "default_summary_version")]
    pub version: u32,
}

fn default_summary_version() -> u32 {
    1
}

impl ContinuationSummary {
    pub fn items(&self) -> Vec<&SummaryItem> {
        self.current_state
            .iter()
            .chain(self.constraints.iter())
            .chain(self.decisions.iter())
            .chain(self.open_work.iter())
            .collect()
    }

    pub fn seq_spans(&self) -> Vec<(i64, i64)> {
        let mut spans: Vec<(i64, i64)> = self
            .items()
            .into_iter()
            .flat_map(|item| item.sources.iter())
            .filter_map(|s| {
                if s.source_type == "seq" {
                    s.lo.map(|lo| (lo, s.hi.unwrap_or(lo)))
                } else {
                    None
                }
            })
            .collect();
        spans.sort_unstable();
        spans.dedup();
        spans
    }

    pub fn render(&self) -> String {
        let mut sections = vec![
            "## Active Task".to_string(),
            self.active_task.clone(),
            format!("Status: {}", self.status),
        ];
        for (title, items) in [
            ("Current State", &self.current_state),
            ("Constraints", &self.constraints),
            ("Decisions", &self.decisions),
            ("Open Work", &self.open_work),
        ] {
            sections.push(String::new());
            sections.push(format!("## {title}"));
            if items.is_empty() {
                sections.push("(none)".to_string());
            } else {
                for item in items {
                    sections.push(item.render());
                }
            }
        }
        sections.join("\n").trim().to_string()
    }

    pub fn render_background(&self, stale: bool, include_envelope: bool) -> String {
        let state_note = if stale {
            "\nSummary status: stale because the latest update failed."
        } else {
            ""
        };
        let (lo, hi) = self.covered_seq;
        let history = format!(
            "Exact archived content remains in conversation_history for\nsequence range {lo}–{hi}. Recall that range only when exact\nwording or evidence is needed."
        );
        let body = format!(
            "{SUMMARY_PREFIX}{state_note}\n{history}\n\n{}",
            self.render()
        );
        if include_envelope {
            format!("<system-info>\n{body}\n</system-info>")
        } else {
            body
        }
    }

    pub fn to_dict(&self) -> Value {
        json!({
            "version": self.version,
            "covered_seq": [self.covered_seq.0, self.covered_seq.1],
            "active_task": self.active_task,
            "status": self.status,
            "current_state": self.current_state,
            "constraints": self.constraints,
            "decisions": self.decisions,
            "open_work": self.open_work,
        })
    }

    pub fn from_dict(data: &Value) -> Option<Self> {
        let parsed: Self = serde_json::from_value(data.clone()).ok()?;
        let active_task = parsed.active_task.trim().to_string();
        let status = parsed.status.trim().to_string();
        if active_task.is_empty()
            || !VALID_SUMMARY_STATUSES.contains(&status.as_str())
            || parsed.covered_seq.0 > parsed.covered_seq.1
            || parsed.version != 1
        {
            return None;
        }
        let items = parsed.items();
        if items.len() > 100 || items.iter().any(|i| i.sources.is_empty()) {
            return None;
        }
        for item in &items {
            if item.text.trim().is_empty() {
                return None;
            }
            for src in &item.sources {
                match src.source_type.as_str() {
                    "seq" => {
                        let lo = src.lo?;
                        let hi = src.hi?;
                        if lo > hi {
                            return None;
                        }
                    }
                    "artifact" | "file" => {
                        if src.value.as_deref().is_none_or(|v| v.trim().is_empty()) {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
        }
        if contains_secret(&parsed.render()) {
            return None;
        }
        Some(Self {
            active_task,
            status,
            ..parsed
        })
    }

    pub fn validate_quality(
        &self,
        evidence_text: &str,
        existing_seqs: &HashSet<i64>,
    ) -> Vec<String> {
        let mut issues = Vec::new();
        let rendered = self.render();
        if !VALID_SUMMARY_STATUSES.contains(&self.status.as_str()) {
            issues.push("invalid status".to_string());
        }
        let items = self.items();
        if items.len() > 100 {
            issues.push("too many factual items".to_string());
        }
        if contains_secret(&rendered) {
            issues.push("summary contains a possible secret".to_string());
        }

        let mut seen_norm = HashSet::new();
        for item in &items {
            let norm = item
                .text
                .to_lowercase()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if !seen_norm.insert(norm) {
                issues.push("summary contains duplicate state items".to_string());
                break;
            }
        }

        let allowed_identifiers = extract_identifiers(evidence_text);
        let mut invented: Vec<String> = extract_identifiers(&rendered)
            .difference(&allowed_identifiers)
            .cloned()
            .collect();
        invented.sort();
        if !invented.is_empty() {
            issues.push(format!(
                "identifiers not present in evidence: {}",
                invented.join(", ")
            ));
        }

        let allowed_non_seq: HashSet<(String, String)> = source_re()
            .captures_iter(evidence_text)
            .filter_map(|caps| {
                let kind = caps.name("kind")?.as_str().to_string();
                let val = caps.name("value")?.as_str().trim().to_string();
                (!val.is_empty()).then_some((kind, val))
            })
            .collect();

        for item in &items {
            if item.sources.is_empty() {
                issues.push("factual item has no source pointer".to_string());
                continue;
            }
            for source in &item.sources {
                if source.source_type == "seq" {
                    let Some(lo) = source.lo else {
                        issues.push("seq pointer has no start".to_string());
                        continue;
                    };
                    let hi = source.hi.unwrap_or(lo);
                    if lo > hi {
                        issues.push(format!("invalid seq range {lo}-{hi}"));
                        continue;
                    }
                    if lo < self.covered_seq.0 || hi > self.covered_seq.1 {
                        issues.push(format!("seq pointer outside covered range: {lo}-{hi}"));
                        continue;
                    }
                    let mut missing = Vec::new();
                    if !existing_seqs.contains(&lo) {
                        missing.push(lo);
                    }
                    if hi != lo && !existing_seqs.contains(&hi) {
                        missing.push(hi);
                    }
                    if !missing.is_empty() {
                        missing.sort_unstable();
                        let joined = missing
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ");
                        issues.push(format!("seq pointer endpoint does not exist: {joined}"));
                    }
                } else {
                    let val = source.value.as_deref().unwrap_or("").to_string();
                    if !allowed_non_seq.contains(&(source.source_type.clone(), val)) {
                        issues.push(format!(
                            "pointer not present in evidence: {}",
                            source.render()
                        ));
                    }
                }
            }
        }

        // Deduplicate preserving order
        let mut dedup_seen = HashSet::new();
        issues.retain(|issue| dedup_seen.insert(issue.clone()));
        issues
    }
}

fn source_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\[(?:seq:(?P<lo>\d+)(?:[-–](?P<hi>\d+))?|(?P<kind>artifact|file):(?P<value>[^\]]+))\]")
            .expect("valid source regex")
    })
}

fn heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^##\s+(.+?)\s*$").expect("valid heading regex"))
}

fn status_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^Status:\s*(\S.*?)\s*$").expect("valid status regex"))
}

fn strip_markdown_fence(text: &str) -> &str {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest_after_lang = rest
            .strip_prefix("markdown")
            .or_else(|| rest.strip_prefix("md"))
            .unwrap_or(rest);
        if let Some(nl) = rest_after_lang.find('\n') {
            let body = &rest_after_lang[nl + 1..];
            if let Some(stripped_end) = body.strip_suffix("```") {
                return stripped_end.trim();
            }
        }
    }
    trimmed
}

fn parse_summary_item(line: &str, fallback: &SummarySource) -> Option<SummaryItem> {
    let mut value = line.trim();
    if let Some(rest) = value
        .strip_prefix("- ")
        .or_else(|| value.strip_prefix("* "))
    {
        value = rest.trim();
    }
    if value.is_empty() || value.eq_ignore_ascii_case("(none)") {
        return None;
    }
    let cleaned = source_re().replace_all(value, "");
    let statement = cleaned.trim().trim_end_matches(';').trim().to_string();
    if statement.is_empty() {
        return None;
    }
    Some(SummaryItem {
        text: statement,
        sources: vec![fallback.clone()],
    })
}

/// Parse plain-Markdown continuation summary into [`ContinuationSummary`], returning `None` on malformed output.
pub fn parse_plain_markdown(text: &str, covered_seq: (i64, i64)) -> Option<ContinuationSummary> {
    let raw = strip_markdown_fence(text);
    let mut sections: BTreeMap<&str, Vec<String>> =
        SUMMARY_SECTIONS.iter().map(|&s| (s, Vec::new())).collect();
    let mut headings: Vec<String> = Vec::new();
    let mut current: Option<&str> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if let Some(caps) = heading_re().captures(trimmed) {
            let title = caps.get(1)?.as_str().trim().to_string();
            headings.push(title.clone());
            current = SUMMARY_SECTIONS.iter().copied().find(|&s| s == title);
            continue;
        }
        if !trimmed.is_empty() {
            let sec = current?;
            sections.get_mut(sec)?.push(trimmed.to_string());
        }
    }

    let expected_headings: Vec<String> =
        SUMMARY_SECTIONS.iter().map(|s| (*s).to_string()).collect();
    if headings != expected_headings {
        return None;
    }

    let mut status = String::new();
    let mut status_count = 0usize;
    let mut task_lines = Vec::new();
    for line in &sections["Active Task"] {
        if let Some(caps) = status_re().captures(line) {
            status_count += 1;
            status = caps.get(1)?.as_str().trim().to_string();
        } else {
            let cleaned = line.trim_start_matches(['-', '*', ' ']).trim();
            if !cleaned.is_empty() {
                task_lines.push(cleaned.to_string());
            }
        }
    }
    let active_task = task_lines.join(" ").trim().to_string();
    if active_task.is_empty()
        || status_count != 1
        || !VALID_SUMMARY_STATUSES.contains(&status.as_str())
    {
        return None;
    }

    let fallback = SummarySource::seq(covered_seq.0, covered_seq.1);
    let mut parsed_lists: BTreeMap<&str, Vec<SummaryItem>> = BTreeMap::new();
    for title in &SUMMARY_SECTIONS[1..] {
        let lines = &sections[title];
        if lines.is_empty() {
            return None;
        }
        if lines.iter().any(|l| l.eq_ignore_ascii_case("(none)")) && lines.len() != 1 {
            return None;
        }
        if lines.iter().any(|l| {
            !l.starts_with("- ") && !l.starts_with("* ") && !l.eq_ignore_ascii_case("(none)")
        }) {
            return None;
        }
        let items: Vec<SummaryItem> = lines
            .iter()
            .filter_map(|line| parse_summary_item(line, &fallback))
            .collect();
        parsed_lists.insert(*title, items);
    }

    let has_any = parsed_lists.values().any(|items| !items.is_empty());
    if !has_any {
        return None;
    }

    Some(ContinuationSummary {
        covered_seq,
        active_task,
        status,
        current_state: parsed_lists.remove("Current State").unwrap_or_default(),
        constraints: parsed_lists.remove("Constraints").unwrap_or_default(),
        decisions: parsed_lists.remove("Decisions").unwrap_or_default(),
        open_work: parsed_lists.remove("Open Work").unwrap_or_default(),
        version: 1,
    })
}

/// Build the incremental Markdown continuation-summary prompt (`scroll/continuation_summary.py`).
pub fn build_update_prompt(
    is_update: bool,
    previous: Option<&ContinuationSummary>,
    archived_context: &str,
    covered_seq: (i64, i64),
    repair_issues: &[String],
    focus_hint: &str,
    language: &str,
) -> String {
    let previous_text = previous
        .map(|p| redact_secrets(&p.render()))
        .unwrap_or_else(|| "(none)".to_string());
    let archived_context = redact_secrets(archived_context);
    let is_zh = language.to_ascii_lowercase().starts_with("zh");

    let instructions = match (is_zh, is_update) {
        (true, false) => "根据新归档的上下文生成第一份 continuation summary。提取当前有效的任务状态，不要复述对话过程。",
        (true, true) => "使用新归档的上下文更新上一份 continuation summary，并返回一份完整的替代状态。以上一份 summary 为基线：保留仍然相关且未被反驳的条目，合并新事实；只有条目被明确取代、完成、撤回或显然过期时才能删除，并把已完成工作移出 Open Work。",
        (false, false) => "Create the first continuation summary from the newly archived context. Extract the effective task state; do not narrate the conversation.",
        (false, true) => "Update the previous continuation summary using the newly archived context. Return one complete replacement state. Treat the previous summary as the baseline: preserve items that remain relevant and are not contradicted; incorporate new facts; remove items only when they are explicitly superseded, completed, withdrawn, or clearly obsolete; and move completed work out of Open Work.",
    };

    let safe_hint: String = redact_secrets(focus_hint.trim())
        .chars()
        .take(2000)
        .collect();
    let focus_block = if safe_hint.is_empty() {
        String::new()
    } else if is_zh {
        format!("\n本次压缩的临时关注提示：\n---\n{safe_hint}\n---\n")
    } else {
        format!("\nOne-shot compaction focus hint:\n---\n{safe_hint}\n---\n")
    };

    let repair_block = if repair_issues.is_empty() {
        String::new()
    } else {
        let joined: String = repair_issues
            .iter()
            .map(|i| redact_secrets(i).chars().take(500).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n- ");
        if is_zh {
            format!("\n上一份候选 summary 未通过本地校验：\n- {joined}\n")
        } else {
            format!("\nThe previous candidate failed local validation:\n- {joined}\n")
        }
    };

    let (lo, hi) = covered_seq;
    if is_zh {
        format!(
            "{instructions}\n{focus_block}{repair_block}\n只返回普通 Markdown 文本，严格按以下顺序和名称输出 headings：\n\n## Active Task\n一句简洁的当前任务描述\nStatus: in_progress | blocked | completed | unknown\n\n## Current State\n- 当前有效事实与已验证进展\n\n## Constraints\n- 仍然有效的约束与偏好\n\n## Decisions\n- 当前有效决定\n\n## Open Work\n- 待办工作、blocker 与下一步\n\n本次更新后覆盖的持久 sequence 范围：\n{lo}–{hi}\n\n上一份 continuation summary：\n---\n{previous_text}\n---\n\n新归档的上下文：\n---\n{archived_context}\n---\n"
        )
    } else {
        format!(
            "{instructions}\n{focus_block}{repair_block}\nReturn ordinary Markdown text only. Use exactly these headings in this order:\n\n## Active Task\none concise current task statement\nStatus: in_progress | blocked | completed | unknown\n\n## Current State\n- current effective facts and verified progress\n\n## Constraints\n- still-active constraints and preferences\n\n## Decisions\n- effective decisions; replace superseded decisions with the latest state\n\n## Open Work\n- pending work, blockers, and next actions\n\nCovered durable sequence range after this update:\n{lo}–{hi}\n\nPrevious continuation summary:\n---\n{previous_text}\n---\n\nNewly archived context:\n---\n{archived_context}\n---\n"
        )
    }
}

// ---------------------------------------------------------------------------
// Eviction Index (`scroll/eviction_index.py`)
// ---------------------------------------------------------------------------

const ARCHIVED_INDEX_END: &[&str] = &["", "═══════════════ END OF ARCHIVED INDEX ═══════════════"];

const LIVE_TURN_BANNER: &[&str] = &[
    "",
    "The CURRENT LIVE TURN is the message(s) that follow this one. Answer the most recent USER message there — NEVER a ⟦headline⟧ listed in the map above; those are archived, not requests. If your current request is not visible in the live turn, recall it first (see above); if recall cannot retrieve it, say so — never answer an older message as if it were the request.",
];

pub fn render_live_turn_banner() -> String {
    LIVE_TURN_BANNER.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    pub seq: i64,
    pub headline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub seq_lo: i64,
    pub seq_hi: i64,
    pub head: String,
    pub tail: String,
}

impl Line {
    pub fn text(&self) -> String {
        if self.head == self.tail {
            self.head.clone()
        } else {
            format!("{} - {}", self.head, self.tail)
        }
    }

    pub fn span(&self) -> String {
        if self.seq_lo == self.seq_hi {
            format!("seq {}", self.seq_lo)
        } else {
            format!("seq {}–{}", self.seq_lo, self.seq_hi)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub seq_lo: i64,
    pub seq_hi: i64,
    pub lines: Vec<Line>,
}

impl Block {
    pub fn first(&self) -> &str {
        self.lines.first().map(|l| l.head.as_str()).unwrap_or("")
    }

    pub fn last(&self) -> &str {
        self.lines.last().map(|l| l.tail.as_str()).unwrap_or("")
    }
}

fn collapse_blocks(blocks: &[Block]) -> Block {
    let seq_lo = blocks.iter().map(|b| b.seq_lo).min().unwrap_or(0);
    let seq_hi = blocks.iter().map(|b| b.seq_hi).max().unwrap_or(0);
    let lines = blocks
        .iter()
        .map(|b| Line {
            seq_lo: b.seq_lo,
            seq_hi: b.seq_hi,
            head: b.first().to_string(),
            tail: b.last().to_string(),
        })
        .collect();
    Block {
        seq_lo,
        seq_hi,
        lines,
    }
}

/// Tier-capped odometer of evicted turns (`scroll/eviction_index.py`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionIndex {
    session_id: String,
    agent_id: Option<String>,
    tiers: Vec<Vec<Block>>,
}

impl EvictionIndex {
    pub fn new(session_id: impl Into<String>, agent_id: Option<String>) -> Self {
        Self {
            session_id: session_id.into(),
            agent_id,
            tiers: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.tiers.iter().all(|t| t.is_empty())
    }

    pub fn tiers(&self) -> &[Vec<Block>] {
        &self.tiers
    }

    /// Append one evicted span as a Tier-0 block and cascade tier carries at `_TIER_CAP`.
    pub fn add_eviction(&mut self, leaves: &[Leaf], seq_lo: i64, seq_hi: i64) {
        let mut lines: Vec<Line> = leaves
            .iter()
            .map(|lf| Line {
                seq_lo: lf.seq,
                seq_hi: lf.seq,
                head: lf.headline.clone(),
                tail: lf.headline.clone(),
            })
            .collect();
        if lines.is_empty() {
            lines.push(Line {
                seq_lo,
                seq_hi,
                head: "(no milestone)".to_string(),
                tail: "(no milestone)".to_string(),
            });
        }
        if self.tiers.is_empty() {
            self.tiers.push(Vec::new());
        }
        self.tiers[0].push(Block {
            seq_lo,
            seq_hi,
            lines,
        });
        self.carry(0);
    }

    fn carry(&mut self, k: usize) {
        if k >= self.tiers.len() || self.tiers[k].len() < _TIER_CAP {
            return;
        }
        let count = self.tiers[k].len() - 1;
        self.carry_run(k, count);
    }

    fn carry_run(&mut self, k: usize, count: usize) {
        let kept = self.tiers[k].split_off(count);
        let older = std::mem::replace(&mut self.tiers[k], kept);
        if k + 1 == self.tiers.len() {
            self.tiers.push(Vec::new());
        }
        self.tiers[k + 1].push(collapse_blocks(&older));
        self.carry(k + 1);
    }

    pub fn to_dict(&self) -> Value {
        let tiers_json: Vec<Value> = self
            .tiers
            .iter()
            .map(|tier| {
                Value::Array(
                    tier.iter()
                        .map(|b| {
                            json!({
                                "seq_lo": b.seq_lo,
                                "seq_hi": b.seq_hi,
                                "lines": b.lines.iter().map(|ln| {
                                    json!([ln.seq_lo, ln.seq_hi, ln.head, ln.tail])
                                }).collect::<Vec<_>>()
                            })
                        })
                        .collect(),
                )
            })
            .collect();
        json!({
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "tiers": tiers_json,
        })
    }

    pub fn from_dict(data: &Value) -> Result<Self> {
        let obj = data.as_object().ok_or_else(|| {
            QwenPawError::Validation("EvictionIndex payload must be an object".into())
        })?;
        let session_id = obj
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let agent_id = obj
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut idx = Self::new(session_id, agent_id);
        let raw_tiers = obj
            .get("tiers")
            .or_else(|| obj.get("levels"))
            .and_then(Value::as_array);

        if let Some(tiers) = raw_tiers {
            for tier_val in tiers {
                let mut blocks = Vec::new();
                if let Some(tier_arr) = tier_val.as_array() {
                    for b_val in tier_arr {
                        let seq_lo = b_val.get("seq_lo").and_then(Value::as_i64).unwrap_or(0);
                        let seq_hi = b_val.get("seq_hi").and_then(Value::as_i64).unwrap_or(0);
                        let mut lines = Vec::new();
                        if let Some(lines_arr) = b_val.get("lines").and_then(Value::as_array) {
                            for ln_val in lines_arr {
                                if let Some(pair) = ln_val.as_array() {
                                    if pair.len() == 4 {
                                        lines.push(Line {
                                            seq_lo: pair[0].as_i64().unwrap_or(0),
                                            seq_hi: pair[1].as_i64().unwrap_or(0),
                                            head: pair[2].as_str().unwrap_or("").to_string(),
                                            tail: pair[3].as_str().unwrap_or("").to_string(),
                                        });
                                    }
                                }
                            }
                        }
                        blocks.push(Block {
                            seq_lo,
                            seq_hi,
                            lines,
                        });
                    }
                }
                idx.tiers.push(blocks);
            }
        }
        Ok(idx)
    }

    pub fn render_default(&self) -> String {
        self.render(true, true, None)
    }

    pub fn render(
        &self,
        include_envelope: bool,
        include_live_banner: bool,
        detail_char_budget: Option<usize>,
    ) -> String {
        let mut out = vec![
            "[context compressed] The turns below were evicted from the live window but remain durable in conversation_history. This is an ARCHIVED MAP for reference only — NOT the live conversation. Read it top (oldest) to bottom (most recently compressed); the live turns follow after the banner at the end. Each '·' line is a seq span you can re-expand.".to_string(),
            String::new(),
            "Re-expand a span with the recall_history tool: recall_history(op=\"expand\", lo, hi) for the full turns (seq is a globally-unique address, so a span needs no other filter); op=\"search\" finds a seq by keywords. For advanced recall (sessions, custom SQL) use a more advanced Python recall tool if one is available to you.".to_string(),
            String::new(),
        ];
        out.extend(self.tier_lines(detail_char_budget));
        for line in ARCHIVED_INDEX_END {
            out.push((*line).to_string());
        }
        if include_live_banner {
            for line in LIVE_TURN_BANNER {
                out.push((*line).to_string());
            }
        }
        let body = out.join("\n");
        if include_envelope {
            format!("<system-info>\n{body}\n</system-info>")
        } else {
            body
        }
    }

    pub fn describe(&self) -> String {
        self.tier_lines(None).join("\n")
    }

    fn bounded_headline(text: &str, limit: usize) -> String {
        if text.chars().count() <= limit {
            return text.to_string();
        }
        let take = limit.saturating_sub(3).max(1);
        let prefix: String = text.chars().take(take).collect();
        format!("{}...", prefix.trim_end())
    }

    fn bounded_line_text(line: &Line, limit: usize) -> String {
        if line.head == line.tail {
            return Self::bounded_headline(&line.head, limit);
        }
        let endpoint_limit = (limit / 2).max(1);
        format!(
            "{} - {}",
            Self::bounded_headline(&line.head, endpoint_limit),
            Self::bounded_headline(&line.tail, endpoint_limit)
        )
    }

    fn lines_char_len(lines: &[String]) -> usize {
        if lines.is_empty() {
            0
        } else {
            lines.iter().map(|s| s.chars().count()).sum::<usize>() + (lines.len() - 1)
        }
    }

    fn tier_lines(&self, detail_char_budget: Option<usize>) -> Vec<String> {
        let headline_limit = detail_char_budget.map(|_| _HEADLINE_VIEW_CHARS);
        let expanded = self.expanded_tier_lines(headline_limit);
        let Some(budget) = detail_char_budget else {
            return expanded;
        };
        if Self::lines_char_len(&expanded) <= budget {
            return expanded;
        }
        let endpoints = self.endpoint_tier_lines();
        if Self::lines_char_len(&endpoints) <= budget {
            return endpoints;
        }
        self.global_span_lines()
    }

    fn expanded_tier_lines(&self, headline_limit: Option<usize>) -> Vec<String> {
        let mut out = Vec::new();
        for (k, tier) in self.tiers.iter().enumerate().rev() {
            if tier.is_empty() {
                continue;
            }
            let label = if k == 0 {
                "recently compressed"
            } else {
                "older msgs"
            };
            out.push(format!("===== Tier {k} ({label}) ====="));
            for block in tier {
                out.push(format!("  [seq {}–{}]", block.seq_lo, block.seq_hi));
                for ln in &block.lines {
                    let text = match headline_limit {
                        Some(limit) => Self::bounded_line_text(ln, limit),
                        None => ln.text(),
                    };
                    out.push(format!("    · {}  ⟦ {} ⟧", ln.span(), text));
                }
            }
        }
        out
    }

    fn endpoint_tier_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let endpoint_limit = _HEADLINE_VIEW_CHARS / 2;
        for (k, tier) in self.tiers.iter().enumerate().rev() {
            if tier.is_empty() {
                continue;
            }
            let label = if k == 0 {
                "recently compressed"
            } else {
                "older msgs"
            };
            out.push(format!("===== Tier {k} ({label}; details folded) ====="));
            for block in tier {
                let head = Self::bounded_headline(block.first(), endpoint_limit);
                let tail = Self::bounded_headline(block.last(), endpoint_limit);
                let text = if head == tail {
                    head
                } else {
                    format!("{head} - {tail}")
                };
                let span = if block.seq_lo == block.seq_hi {
                    format!("seq {}", block.seq_lo)
                } else {
                    format!("seq {}–{}", block.seq_lo, block.seq_hi)
                };
                out.push(format!("  · {span}  ⟦ {text} ⟧"));
            }
        }
        out
    }

    fn global_span_lines(&self) -> Vec<String> {
        let blocks: Vec<&Block> = self.tiers.iter().flat_map(|t| t.iter()).collect();
        if blocks.is_empty() {
            return Vec::new();
        }
        let lo = blocks.iter().map(|b| b.seq_lo).min().unwrap_or(0);
        let hi = blocks.iter().map(|b| b.seq_hi).max().unwrap_or(0);
        vec![
            "===== Archived index (details folded to fit context) =====".to_string(),
            format!("  [seq {lo}–{hi}]"),
            format!(
                "    · Index details omitted; recover this span with recall_history(op=\"expand\", lo={lo}, hi={hi})"
            ),
        ]
    }
}

// ---------------------------------------------------------------------------
// ScrollHistoryStore (`scroll/history.py` + `scroll/memoryspace.py`)
// ---------------------------------------------------------------------------

const SCROLL_SCHEMA_VERSION: i32 = 1;

const SCROLL_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS conversation_history (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id   TEXT NOT NULL,
    agent_id     TEXT,
    kind         TEXT NOT NULL,
    role         TEXT,
    name         TEXT,
    content      TEXT,
    tool_call_id TEXT,
    tool_input   TEXT,
    tool_state   TEXT,
    headline     TEXT,
    blocks       TEXT,
    metadata     TEXT,
    created_at   TEXT,
    dedup_key    TEXT
);

CREATE INDEX IF NOT EXISTS ch_session ON conversation_history(session_id);
CREATE INDEX IF NOT EXISTS ch_agent ON conversation_history(agent_id);
CREATE INDEX IF NOT EXISTS ch_kind ON conversation_history(kind);
CREATE INDEX IF NOT EXISTS ch_created_at ON conversation_history(created_at);
CREATE UNIQUE INDEX IF NOT EXISTS ux_dedup ON conversation_history(session_id, dedup_key);

CREATE TABLE IF NOT EXISTS history_migrations (
    agent_id      TEXT NOT NULL,
    migration_key TEXT NOT NULL,
    completed_at  TEXT NOT NULL,
    PRIMARY KEY (agent_id, migration_key)
);
"#;

const SCROLL_FTS_SQL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS conversation_history_fts
USING fts5(content, content='conversation_history', content_rowid='seq', tokenize='porter unicode61');

CREATE TRIGGER IF NOT EXISTS conversation_history_ai AFTER INSERT ON conversation_history
WHEN NEW.name IS NULL OR NEW.name NOT IN ('recall_history_python', 'recall_history')
BEGIN
    INSERT INTO conversation_history_fts(rowid, content)
    VALUES (NEW.seq, COALESCE(NEW.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS conversation_history_ad AFTER DELETE ON conversation_history
WHEN OLD.name IS NULL OR OLD.name NOT IN ('recall_history_python', 'recall_history')
BEGIN
    INSERT INTO conversation_history_fts(conversation_history_fts, rowid, content)
    VALUES ('delete', OLD.seq, COALESCE(OLD.content, ''));
END;

CREATE TRIGGER IF NOT EXISTS conversation_history_au AFTER UPDATE ON conversation_history
BEGIN
    INSERT INTO conversation_history_fts(conversation_history_fts, rowid, content)
    SELECT 'delete', OLD.seq, COALESCE(OLD.content, '')
    WHERE OLD.name IS NULL OR OLD.name NOT IN ('recall_history_python', 'recall_history');

    INSERT INTO conversation_history_fts(rowid, content)
    SELECT NEW.seq, COALESCE(NEW.content, '')
    WHERE NEW.name IS NULL OR NEW.name NOT IN ('recall_history_python', 'recall_history');
END;
"#;

fn storage_err(err: rusqlite::Error) -> QwenPawError {
    QwenPawError::Storage(format!("scroll sqlite error: {err}"))
}

fn contains_cjk(text: &str) -> bool {
    text.chars().any(|c| {
        matches!(
            c as u32,
            0x3040..=0x30ff
                | 0x3400..=0x4dbf
                | 0x4e00..=0x9fff
                | 0xac00..=0xd7af
                | 0xf900..=0xfaff
                | 0x20000..=0x2fa1f
        )
    })
}

fn or_query_groups(raw: &str) -> Vec<String> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.is_empty() {
        return vec![raw.to_string()];
    }
    let mut groups = Vec::new();
    let mut current = Vec::new();
    for tok in tokens {
        if tok == "OR" {
            if current.is_empty() {
                return vec![raw.to_string()];
            }
            groups.push(current.join(" "));
            current.clear();
        } else {
            current.push(tok);
        }
    }
    if current.is_empty() {
        return vec![raw.to_string()];
    }
    groups.push(current.join(" "));
    groups
}

fn fts_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\w+").expect("valid word regex"))
}

/// Sanitize free-form query text into FTS5 `MATCH` syntax (`scroll/memoryspace.py::fts_match_query`).
pub fn fts_match_query(raw: &str) -> String {
    let render_group = |group: &str| -> String {
        fts_token_re()
            .find_iter(group)
            .map(|m| {
                let tok = m.as_str();
                if matches!(tok, "AND" | "OR" | "NOT") {
                    tok.to_string()
                } else {
                    format!("\"{}\"", tok.replace('"', "\"\""))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };

    let groups = or_query_groups(raw);
    let rendered: Vec<String> = groups.iter().map(|g| render_group(g)).collect();
    if rendered.iter().any(|g| g.is_empty()) {
        render_group(raw)
    } else {
        rendered.join(" OR ")
    }
}

fn like_pattern(term: &str) -> String {
    let escaped = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// SQLite-backed durable conversation history & FTS5 search store (`history.db`).
pub struct ScrollHistoryStore {
    path: PathBuf,
    conn: Mutex<Connection>,
    fts_enabled: bool,
    token_counts: Mutex<HashMap<i64, i64>>,
}

impl std::fmt::Debug for ScrollHistoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrollHistoryStore")
            .field("path", &self.path)
            .field("fts_enabled", &self.fts_enabled)
            .finish()
    }
}

impl ScrollHistoryStore {
    /// Open (or create + migrate) a `ScrollHistoryStore` at `db_path`.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&path, flags).map_err(storage_err)?;
        Self::init_connection(path, conn)
    }

    /// Open `<workspace>/<db_filename>` (defaulting empty `db_filename` to `"history.db"`).
    pub fn open_in_workspace(workspace_dir: impl AsRef<Path>, db_filename: &str) -> Result<Self> {
        let name = if db_filename.trim().is_empty() {
            "history.db"
        } else {
            db_filename.trim()
        };
        Self::open(workspace_dir.as_ref().join(name))
    }

    /// Create an ephemeral in-memory `ScrollHistoryStore` for unit tests.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(storage_err)?;
        Self::init_connection(PathBuf::from(":memory:"), conn)
    }

    fn init_connection(path: PathBuf, conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(storage_err)?;
        if path != Path::new(":memory:") {
            conn.execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(storage_err)?;
        }

        let current_version: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(storage_err)?;
        if current_version > SCROLL_SCHEMA_VERSION {
            return Err(QwenPawError::Validation(format!(
                "history schema version {current_version} is newer than supported version {SCROLL_SCHEMA_VERSION}"
            )));
        }

        conn.execute_batch(SCROLL_SCHEMA_SQL).map_err(storage_err)?;

        let fts_existed: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'conversation_history_fts'",
                [],
                |_| Ok(true),
            )
            .optional()
            .map_err(storage_err)?
            .unwrap_or(false);

        let fts_enabled = match conn.execute_batch(SCROLL_FTS_SQL) {
            Ok(()) => {
                if !fts_existed {
                    let _ = conn.execute(
                        "INSERT INTO conversation_history_fts(conversation_history_fts) VALUES('rebuild')",
                        [],
                    );
                    let mut stmt = conn
                        .prepare(
                            "SELECT seq, COALESCE(content, '') FROM conversation_history WHERE name IN (?, ?)",
                        )
                        .map_err(storage_err)?;
                    let rows: Vec<(i64, String)> = stmt
                        .query_map(params![_RECALL_TOOL_NAMES[0], _RECALL_TOOL_NAMES[1]], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .map_err(storage_err)?
                        .filter_map(std::result::Result::ok)
                        .collect();
                    for (seq, content) in rows {
                        let _ = conn.execute(
                            "INSERT INTO conversation_history_fts(conversation_history_fts, rowid, content) VALUES('delete', ?, ?)",
                            params![seq, content],
                        );
                    }
                }
                true
            }
            Err(err)
                if err
                    .to_string()
                    .to_lowercase()
                    .contains("no such module: fts5") =>
            {
                false
            }
            Err(err) => return Err(storage_err(err)),
        };

        if current_version != SCROLL_SCHEMA_VERSION {
            conn.execute_batch(&format!("PRAGMA user_version = {SCROLL_SCHEMA_VERSION};"))
                .map_err(storage_err)?;
        }

        Ok(Self {
            path,
            conn: Mutex::new(conn),
            fts_enabled,
            token_counts: Mutex::new(HashMap::new()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fts_enabled(&self) -> bool {
        self.fts_enabled
    }

    /// Update an already-inserted row in place (`ScrollContextManager` extending assistant turn).
    #[allow(clippy::too_many_arguments)]
    pub fn update_entry(
        &self,
        seq: i64,
        content: Option<&str>,
        headline: Option<&str>,
        blocks_json: Option<&str>,
        tool_call_id: Option<&str>,
        name: Option<&str>,
        tool_state: Option<&str>,
        tool_input_json: Option<&str>,
        metadata_json: Option<&str>,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        conn.execute(
            "UPDATE conversation_history
             SET content = ?, headline = ?, blocks = ?, tool_call_id = ?, name = ?,
                 tool_state = ?, tool_input = ?, metadata = COALESCE(?, metadata)
             WHERE seq = ?",
            params![
                content,
                headline,
                blocks_json,
                tool_call_id,
                name,
                tool_state,
                tool_input_json,
                metadata_json,
                seq,
            ],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    pub fn append_full_entry(
        &self,
        turn: &NewHistoryTurn,
        tool_input_json: Option<&str>,
        tool_state: Option<&str>,
        blocks_json: Option<&str>,
    ) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let tx = conn.transaction().map_err(storage_err)?;

        let inserted = tx
            .execute(
                "INSERT INTO conversation_history (
                    session_id, agent_id, kind, role, name, content, tool_call_id,
                    tool_input, tool_state, headline, blocks, metadata, created_at, dedup_key
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(session_id, dedup_key) DO NOTHING",
                params![
                    turn.session_id,
                    (!turn.agent_id.is_empty()).then_some(turn.agent_id.as_str()),
                    turn.kind,
                    turn.role,
                    turn.tool_name,
                    turn.content,
                    turn.call_id,
                    tool_input_json,
                    tool_state,
                    turn.headline,
                    blocks_json,
                    turn.metadata_json,
                    now,
                    turn.dedup_key,
                ],
            )
            .map_err(storage_err)?;

        let seq = if inserted == 0 {
            if let Some(ref key) = turn.dedup_key {
                tx.query_row(
                    "SELECT seq FROM conversation_history WHERE session_id = ? AND dedup_key = ?",
                    params![turn.session_id, key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage_err)?
                .unwrap_or(0)
            } else {
                0
            }
        } else {
            tx.last_insert_rowid()
        };
        tx.commit().map_err(storage_err)?;

        if seq > 0 && turn.token_count > 0 {
            if let Ok(mut counts) = self.token_counts.lock() {
                counts.insert(seq, turn.token_count);
            }
        }
        Ok(seq)
    }

    pub fn count(&self, session_id: &str) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM conversation_history WHERE session_id = ?",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(storage_err)?;
        Ok(n.max(0) as usize)
    }

    pub fn existing_seqs(&self, seqs: &HashSet<i64>) -> Result<HashSet<i64>> {
        if seqs.is_empty() {
            return Ok(HashSet::new());
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let mut out = HashSet::new();
        let ordered: Vec<i64> = seqs.iter().copied().collect();
        for chunk in ordered.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!("SELECT seq FROM conversation_history WHERE seq IN ({placeholders})");
            let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
            let params_iter = rusqlite::params_from_iter(chunk.iter());
            let rows = stmt
                .query_map(params_iter, |r| r.get::<_, i64>(0))
                .map_err(storage_err)?;
            for r in rows {
                out.insert(r.map_err(storage_err)?);
            }
        }
        Ok(out)
    }

    pub fn contents_by_seqs(&self, seqs: &HashSet<i64>) -> Result<HashMap<i64, Option<String>>> {
        if seqs.is_empty() {
            return Ok(HashMap::new());
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let mut out = HashMap::new();
        let ordered: Vec<i64> = seqs.iter().copied().collect();
        for chunk in ordered.chunks(500) {
            let placeholders = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT seq, content FROM conversation_history WHERE seq IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
            let params_iter = rusqlite::params_from_iter(chunk.iter());
            let rows = stmt
                .query_map(params_iter, |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .map_err(storage_err)?;
            for r in rows {
                let (s, c) = r.map_err(storage_err)?;
                out.insert(s, c);
            }
        }
        Ok(out)
    }

    pub fn migration_complete(&self, agent_id: &str, key: &str) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM history_migrations WHERE agent_id = ? AND migration_key = ?",
                params![agent_id, key],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        Ok(found.is_some())
    }

    pub fn complete_migration(&self, agent_id: &str, key: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        conn.execute(
            "INSERT OR REPLACE INTO history_migrations (agent_id, migration_key, completed_at) VALUES (?, ?, ?)",
            params![agent_id, key, Utc::now().to_rfc3339()],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    pub fn purge(
        &self,
        before_iso: &str,
        dry_run: bool,
        limit: i64,
        kinds: Option<&[&str]>,
    ) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let mut where_sql = "created_at IS NOT NULL AND created_at < ?".to_string();
        let mut bound: Vec<String> = vec![before_iso.to_string()];
        if let Some(ks) = kinds {
            if !ks.is_empty() {
                let ph = vec!["?"; ks.len()].join(", ");
                where_sql.push_str(&format!(" AND kind IN ({ph})"));
                for k in ks {
                    bound.push((*k).to_string());
                }
            }
        }
        if dry_run {
            let sql = format!("SELECT COUNT(*) FROM conversation_history WHERE {where_sql}");
            let count: i64 = conn
                .query_row(&sql, rusqlite::params_from_iter(bound.iter()), |r| r.get(0))
                .map_err(storage_err)?;
            return Ok(count.max(0) as usize);
        }
        let sql = if limit > 0 {
            format!(
                "DELETE FROM conversation_history WHERE seq IN (SELECT seq FROM conversation_history WHERE {where_sql} LIMIT {limit})"
            )
        } else {
            format!("DELETE FROM conversation_history WHERE {where_sql}")
        };
        let deleted = conn
            .execute(&sql, rusqlite::params_from_iter(bound.iter()))
            .map_err(storage_err)?;
        Ok(deleted)
    }

    pub fn check_integrity(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let quick: String = conn
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(storage_err)?;
        if quick != "ok" {
            return Err(QwenPawError::Storage(format!(
                "scroll history quick_check failed: {quick}"
            )));
        }
        if self.fts_enabled {
            conn.execute(
                "INSERT INTO conversation_history_fts(conversation_history_fts) VALUES('integrity-check')",
                [],
            )
            .map_err(storage_err)?;
        }
        Ok(())
    }

    fn map_history_row(&self, row: &rusqlite::Row<'_>) -> rusqlite::Result<HistoryRecord> {
        let seq: i64 = row.get("seq")?;
        let content: String = row.get::<_, Option<String>>("content")?.unwrap_or_default();
        let token_count = self
            .token_counts
            .lock()
            .ok()
            .and_then(|m| m.get(&seq).copied())
            .unwrap_or_else(|| estimate_tokens(&content) as i64);

        Ok(HistoryRecord {
            seq,
            session_id: row.get("session_id")?,
            agent_id: row
                .get::<_, Option<String>>("agent_id")?
                .unwrap_or_default(),
            role: row.get::<_, Option<String>>("role")?.unwrap_or_default(),
            kind: row.get("kind")?,
            content,
            headline: row.get("headline")?,
            tool_name: row.get("name")?,
            call_id: row.get("tool_call_id")?,
            dedup_key: row.get("dedup_key")?,
            metadata_json: row.get("metadata")?,
            token_count,
            created_at: row
                .get::<_, Option<String>>("created_at")?
                .unwrap_or_default(),
        })
    }

    fn search_like_locked(
        &self,
        conn: &Connection,
        query: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<HistorySearchHit>> {
        let groups = or_query_groups(query);
        let mut or_clauses = Vec::new();
        let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();
        for grp in &groups {
            let terms: Vec<&str> = grp.split_whitespace().collect();
            let active_terms = if terms.is_empty() {
                vec![grp.as_str()]
            } else {
                terms
            };
            let and_sql = vec!["content LIKE ? ESCAPE '\\'"; active_terms.len()].join(" AND ");
            or_clauses.push(format!("({and_sql})"));
            for t in active_terms {
                params_vec.push(rusqlite::types::Value::Text(like_pattern(t)));
            }
        }
        let mut where_parts = vec![
            format!("({})", or_clauses.join(" OR ")),
            "(name IS NULL OR name NOT IN (?, ?))".to_string(),
        ];
        params_vec.push(rusqlite::types::Value::Text(
            _RECALL_TOOL_NAMES[0].to_string(),
        ));
        params_vec.push(rusqlite::types::Value::Text(
            _RECALL_TOOL_NAMES[1].to_string(),
        ));
        if let Some(aid) = agent_id {
            where_parts.push("agent_id = ?".to_string());
            params_vec.push(rusqlite::types::Value::Text(aid.to_string()));
        }
        let sql = format!(
            "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
             FROM conversation_history
             WHERE {}
             ORDER BY seq DESC
             LIMIT ?",
            where_parts.join(" AND ")
        );
        params_vec.push(rusqlite::types::Value::Integer(limit as i64));

        let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
                let rec = self.map_history_row(row)?;
                let snippet: String = rec.content.chars().take(240).collect();
                Ok(HistorySearchHit {
                    seq: rec.seq,
                    session_id: rec.session_id,
                    agent_id: rec.agent_id,
                    role: rec.role,
                    headline: rec.headline,
                    snippet,
                    score: 1.0,
                    created_at: rec.created_at,
                })
            })
            .map_err(storage_err)?;
        let mut hits = Vec::new();
        for r in rows {
            hits.push(r.map_err(storage_err)?);
        }
        Ok(hits)
    }
}

impl HistoryArchive for ScrollHistoryStore {
    fn append_turn(&self, turn: &NewHistoryTurn) -> Result<i64> {
        self.append_full_entry(turn, None, None, None)
    }

    fn expand_span(
        &self,
        session_id: &str,
        start_seq: i64,
        end_seq: i64,
    ) -> Result<Vec<HistoryRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        let mut records = Vec::new();
        if session_id.is_empty() {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
                     FROM conversation_history
                     WHERE seq BETWEEN ? AND ?
                     ORDER BY seq ASC",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![start_seq, end_seq], |r| self.map_history_row(r))
                .map_err(storage_err)?;
            for r in rows {
                records.push(r.map_err(storage_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
                     FROM conversation_history
                     WHERE session_id = ? AND seq BETWEEN ? AND ?
                     ORDER BY seq ASC",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![session_id, start_seq, end_seq], |r| {
                    self.map_history_row(r)
                })
                .map_err(storage_err)?;
            for r in rows {
                records.push(r.map_err(storage_err)?);
            }
        }
        Ok(records)
    }

    fn search(
        &self,
        query: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<HistorySearchHit>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;

        if query.trim().is_empty() {
            let mut where_parts = vec!["(name IS NULL OR name NOT IN (?, ?))".to_string()];
            let mut params_vec: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(_RECALL_TOOL_NAMES[0].to_string()),
                rusqlite::types::Value::Text(_RECALL_TOOL_NAMES[1].to_string()),
            ];
            if let Some(aid) = agent_id {
                where_parts.push("agent_id = ?".to_string());
                params_vec.push(rusqlite::types::Value::Text(aid.to_string()));
            }
            let sql = format!(
                "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
                 FROM conversation_history
                 WHERE {}
                 ORDER BY seq DESC
                 LIMIT ?",
                where_parts.join(" AND ")
            );
            params_vec.push(rusqlite::types::Value::Integer(limit as i64));
            let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
                    let rec = self.map_history_row(row)?;
                    let snippet: String = rec.content.chars().take(240).collect();
                    Ok(HistorySearchHit {
                        seq: rec.seq,
                        session_id: rec.session_id,
                        agent_id: rec.agent_id,
                        role: rec.role,
                        headline: rec.headline,
                        snippet,
                        score: 1.0,
                        created_at: rec.created_at,
                    })
                })
                .map_err(storage_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(storage_err)?);
            }
            return Ok(out);
        }

        let fts_query = fts_match_query(query);
        let use_like = !self.fts_enabled || fts_query.is_empty() || contains_cjk(query);
        if use_like {
            return self.search_like_locked(&conn, query, agent_id, limit);
        }

        let mut where_parts = vec![
            "conversation_history_fts MATCH ?".to_string(),
            "(ch.name IS NULL OR ch.name NOT IN (?, ?))".to_string(),
        ];
        let mut params_vec: Vec<rusqlite::types::Value> = vec![
            rusqlite::types::Value::Text(fts_query),
            rusqlite::types::Value::Text(_RECALL_TOOL_NAMES[0].to_string()),
            rusqlite::types::Value::Text(_RECALL_TOOL_NAMES[1].to_string()),
        ];
        if let Some(aid) = agent_id {
            where_parts.push("ch.agent_id = ?".to_string());
            params_vec.push(rusqlite::types::Value::Text(aid.to_string()));
        }
        let sql = format!(
            "SELECT ch.seq, ch.session_id, ch.agent_id, ch.role, ch.kind, ch.content, ch.headline,
                    ch.name, ch.tool_call_id, ch.dedup_key, ch.metadata, ch.created_at,
                    -bm25(conversation_history_fts) AS rank_score,
                    snippet(conversation_history_fts, 0, '[', ']', '...', 16) AS match_snippet
             FROM conversation_history_fts
             JOIN conversation_history ch ON ch.seq = conversation_history_fts.rowid
             WHERE {}
             ORDER BY bm25(conversation_history_fts), ch.seq
             LIMIT ?",
            where_parts.join(" AND ")
        );
        params_vec.push(rusqlite::types::Value::Integer(limit as i64));

        let fts_attempt: std::result::Result<Vec<HistorySearchHit>, ()> = (|| {
            let mut stmt = conn.prepare(&sql).map_err(|_| ())?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(params_vec.iter()), |row| {
                    let rec = self.map_history_row(row)?;
                    let score: f64 = row.get("rank_score")?;
                    let snippet: String = row
                        .get::<_, Option<String>>("match_snippet")?
                        .unwrap_or_default();
                    Ok(HistorySearchHit {
                        seq: rec.seq,
                        session_id: rec.session_id,
                        agent_id: rec.agent_id,
                        role: rec.role,
                        headline: rec.headline,
                        snippet,
                        score,
                        created_at: rec.created_at,
                    })
                })
                .map_err(|_| ())?;
            let mut hits = Vec::new();
            for r in rows {
                hits.push(r.map_err(|_| ())?);
            }
            Ok(hits)
        })();

        match fts_attempt {
            Ok(hits) => Ok(hits),
            Err(()) => self.search_like_locked(&conn, query, agent_id, limit),
        }
    }

    fn recall_tool(&self, session_id: &str, call_id: &str) -> Result<Option<HistoryRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("scroll history lock poisoned".into()))?;
        if session_id.is_empty() {
            conn.query_row(
                "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
                 FROM conversation_history
                 WHERE tool_call_id = ?
                 ORDER BY CASE WHEN kind = 'tool_result' THEN 0 ELSE 1 END, seq DESC
                 LIMIT 1",
                params![call_id],
                |r| self.map_history_row(r),
            )
            .optional()
            .map_err(storage_err)
        } else {
            conn.query_row(
                "SELECT seq, session_id, agent_id, role, kind, content, headline, name, tool_call_id, dedup_key, metadata, created_at
                 FROM conversation_history
                 WHERE session_id = ? AND tool_call_id = ?
                 ORDER BY CASE WHEN kind = 'tool_result' THEN 0 ELSE 1 END, seq DESC
                 LIMIT 1",
                params![session_id, call_id],
                |r| self.map_history_row(r),
            )
            .optional()
            .map_err(storage_err)
        }
    }
}

// ---------------------------------------------------------------------------
// ToolOutputOffloader & ToolResultPruner (`offloader.py` + `tools/utils.py`)
// ---------------------------------------------------------------------------

/// Persists evicted dialog turns to `{dialog_path}/{YYYY-MM-DD}.jsonl` and full
/// truncated/compacted tool outputs to `{tool_results_dir}/{id}.txt`.
#[derive(Debug, Clone)]
pub struct ToolOutputOffloader {
    dialog_path: PathBuf,
    tool_results_dir: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl ToolOutputOffloader {
    pub fn new(dialog_path: impl Into<PathBuf>, tool_results_dir: impl Into<PathBuf>) -> Self {
        Self {
            dialog_path: dialog_path.into(),
            tool_results_dir: tool_results_dir.into(),
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn from_workspace(workspace_dir: impl AsRef<Path>, cfg: &LightContextConfig) -> Self {
        let ws = workspace_dir.as_ref();
        let dialog_dir = resolve_subpath(ws, &cfg.dialog_path, "dialog");
        let tool_dir = resolve_subpath(
            ws,
            &cfg.tool_result_pruning_config.tool_results_cache,
            "tool_results",
        );
        Self::new(dialog_dir, tool_dir)
    }

    pub fn dialog_path(&self) -> &Path {
        &self.dialog_path
    }

    pub fn tool_results_dir(&self) -> &Path {
        &self.tool_results_dir
    }

    /// Append evicted messages as JSONL into `{dialog_path}/{YYYY-MM-DD}.jsonl`.
    pub fn offload_context(&self, _session_id: &str, msgs: &[Message]) -> Result<Option<PathBuf>> {
        if msgs.is_empty() {
            return Ok(None);
        }
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QwenPawError::Storage("offloader lock poisoned".into()))?;
        fs::create_dir_all(&self.dialog_path)?;
        let date_str = Utc::now().format("%Y-%m-%d").to_string();
        let filepath = self.dialog_path.join(format!("{date_str}.jsonl"));
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&filepath)?;
        for msg in msgs {
            let line = serde_json::to_string(msg)?;
            writeln!(file, "{line}")?;
        }
        file.flush()?;
        Ok(Some(filepath))
    }

    /// Persist a full tool output text file to `{tool_results_dir}/` and return its path.
    pub fn offload_tool_result(
        &self,
        session_id: &str,
        call_id: &str,
        content: &str,
        deduplicate: bool,
    ) -> Result<PathBuf> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QwenPawError::Storage("offloader lock poisoned".into()))?;
        fs::create_dir_all(&self.tool_results_dir)?;
        let path = if deduplicate {
            let mut hasher = Sha256::new();
            let key = json!([session_id, call_id, content]).to_string();
            hasher.update(key.as_bytes());
            let hex_id = hex::encode(hasher.finalize());
            self.tool_results_dir.join(format!("{hex_id}.txt"))
        } else {
            self.tool_results_dir
                .join(format!("{}.txt", Uuid::new_v4().simple()))
        };
        if !(deduplicate && path.exists()) {
            write_bytes_atomic(&path, content.as_bytes(), None)?;
        }
        Ok(path)
    }

    /// Remove `.txt` archives older than `retention_days`.
    pub fn cleanup_expired(&self, retention_days: u32) -> Result<usize> {
        if retention_days == 0 || !self.tool_results_dir.exists() {
            return Ok(0);
        }
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QwenPawError::Storage("offloader lock poisoned".into()))?;
        let max_age = Duration::from_secs(u64::from(retention_days) * 24 * 60 * 60);
        let now = SystemTime::now();
        let mut deleted = 0usize;
        for entry in fs::read_dir(&self.tool_results_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("txt") {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if now.duration_since(modified).unwrap_or_default() > max_age
                        && fs::remove_file(&path).is_ok()
                    {
                        deleted += 1;
                    }
                }
            }
        }
        Ok(deleted)
    }
}

fn resolve_subpath(workspace_dir: &Path, configured: &str, fallback: &str) -> PathBuf {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        workspace_dir.join(fallback)
    } else {
        let p = Path::new(trimmed);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace_dir.join(p)
        }
    }
}

/// Truncate oversized tool-result outputs while preserving full artifacts on disk.
#[derive(Debug, Clone, Default)]
pub struct ToolResultPruner {
    config: ToolResultPruningConfig,
    tool_results_dir: Option<PathBuf>,
}

impl ToolResultPruner {
    pub fn new(config: ToolResultPruningConfig, tool_results_dir: Option<PathBuf>) -> Self {
        Self {
            config,
            tool_results_dir,
        }
    }

    pub fn from_workspace(workspace_dir: &Path, config: ToolResultPruningConfig) -> Self {
        let dir = resolve_subpath(workspace_dir, &config.tool_results_cache, "tool_results");
        Self {
            config,
            tool_results_dir: Some(dir),
        }
    }

    pub fn config(&self) -> &ToolResultPruningConfig {
        &self.config
    }

    fn save_fresh_text(&self, text: &str) -> Option<PathBuf> {
        let dir = self.tool_results_dir.as_ref()?;
        fs::create_dir_all(dir).ok()?;
        let path = dir.join(format!("tool-result-{}.txt", Uuid::new_v4().simple()));
        write_bytes_atomic(&path, text.as_bytes(), None).ok()?;
        Some(path)
    }

    /// Truncate `text` to at most `max_bytes` UTF-8 bytes, saving full text first when fresh.
    pub fn prune_text(&self, text: &str, max_bytes: usize) -> (String, Option<Value>) {
        if text.is_empty() || max_bytes == 0 {
            return (text.to_string(), None);
        }
        if text.contains(TRUNCATION_NOTICE_MARKER) {
            return Self::retruncate_marked_text(text, max_bytes);
        }
        if text.len() <= max_bytes {
            return (text.to_string(), None);
        }
        let Some(saved_path) = self.save_fresh_text(text) else {
            return (text.to_string(), None);
        };
        let path_str = saved_path.to_string_lossy().into_owned();
        let total_lines = text.bytes().filter(|&b| b == b'\n').count() + 1;
        let (truncated, meta) =
            Self::truncate_fresh(text, 1, total_lines, max_bytes, Some(&path_str), text.len());
        if !truncated.contains(TRUNCATION_NOTICE_MARKER) {
            return (text.to_string(), None);
        }
        (truncated, Some(meta))
    }

    fn utf8_prefix_end(s: &str, max_bytes: usize) -> usize {
        let mut end = max_bytes.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        end
    }

    fn build_truncation_info(
        file_path: Option<&str>,
        file_size_bytes: Option<usize>,
        total_lines: usize,
        start_line: usize,
        max_bytes: usize,
        excerpt_bytes: usize,
        read_from: Option<usize>,
    ) -> Value {
        let notice = if let Some(next_line) = read_from {
            let full = format!(
                "{TRUNCATION_NOTICE_MARKER}\nThe output above was truncated.\nThe full content is saved to the file and contains {total_lines} lines in total.\nThis excerpt starts at line {start_line} and covers the next {excerpt_bytes} bytes.\nIf the current content is not enough, call `read_file` with file_path=\"{}\" start_line={next_line} to read more.",
                file_path.unwrap_or("")
            );
            if full.len() <= MAX_TRUNCATION_NOTICE_BYTES {
                full
            } else {
                format!(
                    "{TRUNCATION_NOTICE_MARKER}\nOutput truncated; Total lines: {total_lines}; excerpt starts at line {start_line} ({excerpt_bytes} bytes).\nContinue with read_file at line {next_line}."
                )
            }
        } else {
            format!(
                "{TRUNCATION_NOTICE_MARKER}\nThe output above was truncated.\nThe full content is saved to the file and contains {total_lines} lines in total.\nThis excerpt starts at line {start_line} and covers the first {excerpt_bytes} bytes of an oversized line.\nInspect the saved artifact at file_path=\"{}\" with a byte- or structure-aware tool.",
                file_path.unwrap_or("")
            )
        };
        json!({
            "0": {
                "version": 1,
                "file_path": file_path,
                "file_size_bytes": file_size_bytes,
                "total_lines": total_lines,
                "start_line": start_line,
                "max_bytes": max_bytes,
                "excerpt_bytes": excerpt_bytes,
                "read_from": read_from,
                "notice": notice,
            }
        })
    }

    fn truncate_fresh(
        text: &str,
        start_line: usize,
        total_lines: usize,
        max_bytes: usize,
        file_path: Option<&str>,
        file_size_bytes: usize,
    ) -> (String, Value) {
        if text.len() <= max_bytes {
            return (text.to_string(), Value::Null);
        }
        let cut = Self::utf8_prefix_end(text, max_bytes);
        let excerpt = &text[..cut];
        let newline_count = excerpt.bytes().filter(|&b| b == b'\n').count();
        let next_line = start_line + newline_count.max(1);
        let read_from = if newline_count == 0 {
            None
        } else if next_line <= total_lines {
            Some(next_line)
        } else if start_line < total_lines {
            Some(total_lines)
        } else {
            None
        };
        let meta = Self::build_truncation_info(
            file_path,
            Some(file_size_bytes),
            total_lines,
            start_line,
            max_bytes,
            excerpt.len(),
            read_from,
        );
        let notice = meta
            .get("0")
            .and_then(|v| v.get("notice"))
            .and_then(Value::as_str)
            .unwrap_or("");
        (format!("{excerpt}{notice}"), meta)
    }

    fn retruncate_marked_text(text: &str, max_bytes: usize) -> (String, Option<Value>) {
        let Some((head, tail)) = text.split_once(TRUNCATION_NOTICE_MARKER) else {
            return (text.to_string(), None);
        };
        if head.len() <= max_bytes {
            return (text.to_string(), None);
        }
        let cut = Self::utf8_prefix_end(head, max_bytes);
        let excerpt = &head[..cut];
        let newline_count = excerpt.bytes().filter(|&b| b == b'\n').count();
        let file_path = extract_file_path_from_notice(tail);
        let total_lines = extract_usize_from_notice(tail, "contains ", " lines")
            .unwrap_or_else(|| excerpt.bytes().filter(|&b| b == b'\n').count() + 1);
        let start_line = extract_usize_from_notice(tail, "starts at line ", " ").unwrap_or(1);
        let next_line = start_line + newline_count.max(1);
        let read_from = if newline_count == 0 {
            None
        } else {
            Some(next_line.min(total_lines.max(1)))
        };
        let meta = Self::build_truncation_info(
            file_path.as_deref(),
            None,
            total_lines,
            start_line,
            max_bytes,
            excerpt.len(),
            read_from,
        );
        let notice = meta
            .get("0")
            .and_then(|v| v.get("notice"))
            .and_then(Value::as_str)
            .unwrap_or("");
        (format!("{excerpt}{notice}"), Some(meta))
    }

    fn detect_exempt_call_ids(&self, messages: &[Message]) -> HashSet<String> {
        let mut exempt = HashSet::new();
        let exempt_tools: HashSet<String> = self
            .config
            .exempt_tool_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let exempt_exts: Vec<String> = self
            .config
            .exempt_file_extensions
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

        for msg in messages {
            for (call_id, name, args) in extract_tool_calls(msg) {
                if call_id.is_empty() {
                    continue;
                }
                let lower_name = name.to_ascii_lowercase();
                if exempt_tools.contains(&lower_name) {
                    exempt.insert(call_id);
                    continue;
                }
                if lower_name == "read_file" {
                    let arg_str = args.to_string().to_ascii_lowercase();
                    if exempt_exts.iter().any(|ext| arg_str.contains(ext)) {
                        exempt.insert(call_id);
                    }
                }
            }
        }
        exempt
    }

    /// Scan `messages` and prune tool results exceeding tiered recent vs old byte budgets.
    pub fn prune_messages(&self, messages: &mut [Message]) -> usize {
        if !self.config.enabled || messages.is_empty() {
            return 0;
        }
        let mut recent_count = 0usize;
        for msg in messages.iter().rev() {
            if !is_tool_result_msg(msg) {
                break;
            }
            recent_count += 1;
        }
        let keep_recent = recent_count.max(self.config.pruning_recent_n);
        let split_index = messages.len().saturating_sub(keep_recent);
        let exempt_ids = self.detect_exempt_call_ids(messages);

        let mut pruned_count = 0usize;
        for (idx, msg) in messages.iter_mut().enumerate() {
            if !is_tool_result_msg(msg) {
                continue;
            }
            let is_recent = idx >= split_index;
            let base_max = if is_recent {
                self.config.pruning_recent_msg_max_bytes
            } else {
                self.config.pruning_old_msg_max_bytes
            };

            let mut msg_meta_patch: Option<Value> = None;
            for block in &mut msg.content {
                match block {
                    ContentBlock::Data(d) => {
                        let call_id = d
                            .data
                            .get("call_id")
                            .or_else(|| d.data.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let effective_max = if exempt_ids.contains(&call_id) {
                            self.config.pruning_recent_msg_max_bytes
                        } else {
                            base_max
                        };
                        if let Some(output_val) = d.data.get_mut("output") {
                            if let Some(out_str) = output_val.as_str() {
                                let (pruned, meta) = self.prune_text(out_str, effective_max);
                                if pruned != out_str {
                                    *output_val = Value::String(pruned);
                                    pruned_count += 1;
                                    if let Some(m) = meta {
                                        msg_meta_patch = Some(m);
                                    }
                                }
                            } else if let Some(arr) = output_val.as_array_mut() {
                                for item in arr {
                                    if item.get("type").and_then(Value::as_str) == Some("text") {
                                        if let Some(t) = item
                                            .get("text")
                                            .and_then(Value::as_str)
                                            .map(str::to_string)
                                        {
                                            let (pruned, meta) = self.prune_text(&t, effective_max);
                                            if pruned != t {
                                                if let Some(obj) = item.as_object_mut() {
                                                    obj.insert(
                                                        "text".to_string(),
                                                        Value::String(pruned),
                                                    );
                                                }
                                                pruned_count += 1;
                                                if let Some(m) = meta {
                                                    msg_meta_patch = Some(m);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    ContentBlock::Text(t) => {
                        let call_ids = msg
                            .extra
                            .get("tool_call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let effective_max = if exempt_ids.contains(call_ids) {
                            self.config.pruning_recent_msg_max_bytes
                        } else {
                            base_max
                        };
                        let (pruned, meta) = self.prune_text(&t.text, effective_max);
                        if pruned != t.text {
                            t.text = pruned;
                            pruned_count += 1;
                            if let Some(m) = meta {
                                msg_meta_patch = Some(m);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(patch) = msg_meta_patch {
                let meta = msg.metadata.get_or_insert_with(BTreeMap::new);
                meta.insert(TRUNCATION_META_KEY.to_string(), patch);
            }
        }
        pruned_count
    }
}

fn extract_file_path_from_notice(notice: &str) -> Option<String> {
    let marker = "file_path=\"";
    let start = notice.find(marker)? + marker.len();
    let rest = &notice[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_usize_from_notice(notice: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let start = notice.find(prefix)? + prefix.len();
    let rest = &notice[start..];
    let end = rest.find(suffix)?;
    rest[..end].trim().parse::<usize>().ok()
}

// ---------------------------------------------------------------------------
// DecisionCompactor (`decision_compaction.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionCandidate {
    pub call_id: String,
    pub tool_name: String,
    pub message_index: usize,
    pub block_index: usize,
    pub original_output: String,
    pub source_ref: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DecisionAction {
    Keep {
        call_id: String,
    },
    Preview {
        call_id: String,
        probability: f64,
        source_ref: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionCompactionOutcome {
    pub changed: bool,
    pub tokens_before: usize,
    pub tokens_after: usize,
    pub compacted_call_ids: Vec<String>,
}

/// Optional async model evaluator plugged into [`DecisionCompactor`].
#[async_trait]
pub trait DecisionEvaluator: Send + Sync {
    async fn evaluate(
        &self,
        goal: &str,
        candidates: &[DecisionCandidate],
        messages: &[Message],
    ) -> Result<Vec<DecisionAction>>;
}

/// Decision-model context compactor preserving protected active-turn content & validating savings.
pub struct DecisionCompactor {
    config: DecisionCompactConfig,
    evaluator: Option<Arc<dyn DecisionEvaluator>>,
}

impl std::fmt::Debug for DecisionCompactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionCompactor")
            .field("enabled", &self.config.enabled)
            .field("has_evaluator", &self.evaluator.is_some())
            .finish()
    }
}

impl Clone for DecisionCompactor {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            evaluator: self.evaluator.clone(),
        }
    }
}

impl Default for DecisionCompactor {
    fn default() -> Self {
        Self::new(DecisionCompactConfig::default())
    }
}

impl DecisionCompactor {
    pub fn new(config: DecisionCompactConfig) -> Self {
        Self {
            config,
            evaluator: None,
        }
    }

    pub fn with_evaluator(mut self, evaluator: Arc<dyn DecisionEvaluator>) -> Self {
        self.evaluator = Some(evaluator);
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn collect_candidates(
        &self,
        session_id: &str,
        messages: &[Message],
        source_refs: Option<&BTreeMap<String, String>>,
        offloader: Option<&ToolOutputOffloader>,
    ) -> Result<Vec<DecisionCandidate>> {
        let active_start = active_turn_start_index(messages);
        let preserve_start = messages
            .len()
            .saturating_sub(self.config.preserve_recent_messages);
        let protected_from = active_start.min(preserve_start);

        let mut candidates = Vec::new();
        for (mi, msg) in messages.iter().enumerate() {
            if mi >= protected_from || !is_tool_result_msg(msg) {
                continue;
            }
            let msg_already_compacted = msg
                .metadata
                .as_ref()
                .and_then(|m| m.get(DECISION_COMPACTED_META_KEY))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if msg_already_compacted {
                continue;
            }
            for (bi, block) in msg.content.iter().enumerate() {
                let ContentBlock::Data(d) = block else {
                    continue;
                };
                let call_id = d
                    .data
                    .get("call_id")
                    .or_else(|| d.data.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if call_id.is_empty() {
                    continue;
                }
                let tool_name = d
                    .data
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_string();
                let output_str = extract_data_output_string(&d.data);
                if output_str.starts_with(_FOLD_MARK) || output_str.starts_with(_RECALL_FOLD_MARK) {
                    continue;
                }
                if output_str.chars().count() <= self.config.preview_chars + 32 {
                    continue;
                }
                let src_ref = if let Some(refs) = source_refs {
                    match refs.get(&call_id) {
                        Some(r) => r.clone(),
                        None => continue,
                    }
                } else if let Some(off) = offloader {
                    let path = off.offload_tool_result(session_id, &call_id, &output_str, true)?;
                    format!("read_file(file_path={:?})", path.to_string_lossy())
                } else {
                    continue;
                };
                candidates.push(DecisionCandidate {
                    call_id,
                    tool_name,
                    message_index: mi,
                    block_index: bi,
                    original_output: output_str,
                    source_ref: src_ref,
                });
            }
        }
        Ok(candidates)
    }

    pub async fn compact(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
        source_refs: Option<&BTreeMap<String, String>>,
        offloader: Option<&ToolOutputOffloader>,
        divisor: f64,
    ) -> Result<DecisionCompactionOutcome> {
        let tokens_before = estimate_messages_tokens(messages, divisor);
        let unchanged = DecisionCompactionOutcome {
            changed: false,
            tokens_before,
            tokens_after: tokens_before,
            compacted_call_ids: Vec::new(),
        };
        if !self.config.enabled {
            return Ok(unchanged);
        }
        let Some(ref evaluator) = self.evaluator else {
            return Ok(unchanged);
        };

        let candidates = self.collect_candidates(session_id, messages, source_refs, offloader)?;
        if candidates.is_empty() {
            return Ok(unchanged);
        }

        let active_start = active_turn_start_index(messages);
        let goal: String = messages[active_start..]
            .iter()
            .map(|m| m.text_content())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");

        let timeout = Duration::from_secs_f64(self.config.total_timeout_seconds.max(0.1));
        let eval_res =
            tokio::time::timeout(timeout, evaluator.evaluate(&goal, &candidates, messages)).await;
        let Ok(Ok(actions)) = eval_res else {
            return Ok(unchanged);
        };

        let by_id: HashMap<&str, &DecisionCandidate> =
            candidates.iter().map(|c| (c.call_id.as_str(), c)).collect();

        let mut candidate_msgs = messages.clone();
        let mut compacted_ids = Vec::new();
        let mut seen = HashSet::new();

        for action in actions {
            let DecisionAction::Preview {
                call_id,
                probability,
                source_ref,
            } = action
            else {
                continue;
            };
            if probability > self.config.drop_threshold || !seen.insert(call_id.clone()) {
                return Ok(unchanged);
            }
            let Some(cand) = by_id.get(call_id.as_str()) else {
                return Ok(unchanged);
            };
            if source_ref != cand.source_ref {
                return Ok(unchanged);
            }
            let preview: String = cand
                .original_output
                .chars()
                .take(self.config.preview_chars)
                .collect();
            let replacement = format!(
                "{preview}...\n[compacted output; recover full result via {}]",
                cand.source_ref
            );
            let msg = &mut candidate_msgs[cand.message_index];
            if let ContentBlock::Data(ref mut d) = msg.content[cand.block_index] {
                if let Some(obj) = d.data.as_object_mut() {
                    obj.insert("output".to_string(), Value::String(replacement));
                }
            }
            let meta = msg.metadata.get_or_insert_with(BTreeMap::new);
            meta.insert(DECISION_COMPACTED_META_KEY.to_string(), Value::Bool(true));
            compacted_ids.push(call_id);
        }

        if compacted_ids.is_empty() {
            return Ok(unchanged);
        }

        let tokens_after = estimate_messages_tokens(&candidate_msgs, divisor);
        if tokens_after >= tokens_before {
            return Ok(unchanged);
        }
        *messages = candidate_msgs;
        Ok(DecisionCompactionOutcome {
            changed: true,
            tokens_before,
            tokens_after,
            compacted_call_ids: compacted_ids,
        })
    }
}

fn extract_data_output_string(data: &Value) -> String {
    match data.get("output") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// 3-Stage Overflow Recovery (`overflow_recovery.py` + `scroll/manager.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowRecoveryStage {
    PruneAndFoldCompleted = 1,
    EvictMiddleAndFoldThinking = 2,
    FoldActiveAndEmergencyTrim = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverflowRecoveryReport {
    pub recovered: bool,
    pub stages_run: Vec<OverflowRecoveryStage>,
    pub tokens_before: usize,
    pub tokens_after: usize,
}

/// Optional async model-backed summarizer hook for native/scroll compaction.
#[async_trait]
pub trait ContextSummarizer: Send + Sync {
    async fn summarize(&self, prompt: &str, language: &str, max_tokens: usize) -> Result<String>;
}

// ---------------------------------------------------------------------------
// NativeContextManager
// ---------------------------------------------------------------------------

/// Default native context manager supporting tiered tool-result pruning,
/// optional decision-model compaction, middle-turn summarization, and
/// 3-stage context-overflow recovery.
#[derive(Clone)]
pub struct NativeContextManager {
    workspace_dir: Option<PathBuf>,
    config: LightContextConfig,
    pruner: ToolResultPruner,
    offloader: Option<ToolOutputOffloader>,
    decision_compactor: DecisionCompactor,
    summarizer: Option<Arc<dyn ContextSummarizer>>,
    language: String,
    state: Arc<RwLock<NativeState>>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct NativeState {
    last_summary: Option<String>,
    compaction_count: u64,
}

impl std::fmt::Debug for NativeContextManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeContextManager")
            .field("workspace_dir", &self.workspace_dir)
            .field("strategy", &self.config.strategy)
            .finish()
    }
}

impl Default for NativeContextManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeContextManager {
    /// Construct a standalone `NativeContextManager` with default configuration.
    pub fn new() -> Self {
        let config = LightContextConfig::default();
        let pruner = ToolResultPruner::new(config.tool_result_pruning_config.clone(), None);
        let decision_compactor = DecisionCompactor::new(config.decision_compact_config.clone());
        Self {
            workspace_dir: None,
            config,
            pruner,
            offloader: None,
            decision_compactor,
            summarizer: None,
            language: "en".to_string(),
            state: Arc::new(RwLock::new(NativeState::default())),
        }
    }

    pub fn with_config(workspace_dir: Option<PathBuf>, config: LightContextConfig) -> Self {
        let offloader = workspace_dir
            .as_deref()
            .map(|ws| ToolOutputOffloader::from_workspace(ws, &config));
        let pruner = match workspace_dir.as_deref() {
            Some(ws) => {
                ToolResultPruner::from_workspace(ws, config.tool_result_pruning_config.clone())
            }
            None => ToolResultPruner::new(config.tool_result_pruning_config.clone(), None),
        };
        let decision_compactor = DecisionCompactor::new(config.decision_compact_config.clone());
        Self {
            workspace_dir,
            config,
            pruner,
            offloader,
            decision_compactor,
            summarizer: None,
            language: "en".to_string(),
            state: Arc::new(RwLock::new(NativeState::default())),
        }
    }

    pub fn with_decision_evaluator(mut self, evaluator: Arc<dyn DecisionEvaluator>) -> Self {
        self.decision_compactor = self.decision_compactor.with_evaluator(evaluator);
        self
    }

    pub fn with_summarizer(mut self, summarizer: Arc<dyn ContextSummarizer>) -> Self {
        self.summarizer = Some(summarizer);
        self
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = language.into();
        self
    }

    fn divisor(&self) -> f64 {
        let d = self.config.token_count_estimate_divisor;
        if d > 0.0 && d.is_finite() {
            d
        } else {
            DEFAULT_ESTIMATE_DIVISOR
        }
    }

    fn build_deterministic_summary(middle: &[Message], instruction: Option<&str>) -> String {
        let mut bullets = Vec::new();
        for msg in middle {
            let role = match msg.role.unwrap_or(Role::User) {
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::System => "system",
                Role::Tool => "tool",
            };
            let raw = redact_secrets(&msg.text_content());
            let clean: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            if !clean.is_empty() {
                let preview: String = clean.chars().take(180).collect();
                bullets.push(format!("- [{role}] {preview}"));
            } else if !extract_tool_calls(msg).is_empty() {
                let names: Vec<String> = extract_tool_calls(msg)
                    .into_iter()
                    .map(|(_, n, _)| n)
                    .collect();
                bullets.push(format!(
                    "- [assistant] called tool(s): {}",
                    names.join(", ")
                ));
            }
            if bullets.len() >= 16 {
                break;
            }
        }
        let mut out = String::from("[archived conversation summary]");
        if let Some(hint) = instruction.map(str::trim).filter(|s| !s.is_empty()) {
            out.push_str(&format!("\nFocus: {}", redact_secrets(hint)));
        }
        if bullets.is_empty() {
            out.push_str("\n- Earlier turns compacted.");
        } else {
            out.push('\n');
            out.push_str(&bullets.join("\n"));
        }
        out
    }

    /// Execute explicit 3-stage overflow recovery and return stage diagnostics.
    pub async fn run_overflow_recovery(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
    ) -> Result<OverflowRecoveryReport> {
        let div = self.divisor();
        let tokens_before = estimate_messages_tokens(messages, div);
        let mut stages = Vec::new();

        // Stage 1: Prune/fold completed tool outputs and strip non-active inline media
        stages.push(OverflowRecoveryStage::PruneAndFoldCompleted);
        self.pruner.prune_messages(messages);
        let active_start = active_turn_start_index(messages);
        for (idx, msg) in messages.iter_mut().enumerate() {
            if idx >= active_start || msg.role == Some(Role::System) {
                continue;
            }
            strip_inline_media_in_message(msg);
        }
        let after_s1 = estimate_messages_tokens(messages, div);
        if after_s1 < tokens_before {
            return Ok(OverflowRecoveryReport {
                recovered: true,
                stages_run: stages,
                tokens_before,
                tokens_after: after_s1,
            });
        }

        // Stage 2: Compact middle turns (preserve leading system msgs + active turn)
        stages.push(OverflowRecoveryStage::EvictMiddleAndFoldThinking);
        let comp = self.compact(session_id, messages, None).await?;
        if comp.compacted && comp.new_tokens < tokens_before {
            return Ok(OverflowRecoveryReport {
                recovered: true,
                stages_run: stages,
                tokens_before,
                tokens_after: comp.new_tokens,
            });
        }

        // Stage 3: Strip inline media in active turn + emergency drop of oldest non-system, non-latest-user messages
        stages.push(OverflowRecoveryStage::FoldActiveAndEmergencyTrim);
        for msg in messages.iter_mut() {
            if msg.role != Some(Role::System) {
                strip_inline_media_in_message(msg);
            }
        }
        let latest_user = active_turn_start_index(messages);
        if messages.len() > 2 {
            let mut trimmed = Vec::with_capacity(messages.len());
            let mut dropped = false;
            for (idx, msg) in messages.iter().enumerate() {
                if !dropped && msg.role != Some(Role::System) && idx < latest_user {
                    dropped = true;
                    continue;
                }
                trimmed.push(msg.clone());
            }
            if !dropped && messages.len() > 1 {
                // Drop oldest non-system message after latest_user (excluding the very last message)
                let last_idx = trimmed.len().saturating_sub(1);
                if let Some(pos) = trimmed[..last_idx]
                    .iter()
                    .position(|m| m.role != Some(Role::System) && !is_real_user_message(m))
                {
                    trimmed.remove(pos);
                }
            }
            *messages = remove_unpaired_tool_messages(trimmed);
        }

        let tokens_after = estimate_messages_tokens(messages, div);
        Ok(OverflowRecoveryReport {
            recovered: tokens_after < tokens_before,
            stages_run: stages,
            tokens_before,
            tokens_after,
        })
    }
}

fn strip_inline_media_in_message(msg: &mut Message) -> bool {
    let mut changed = false;
    for block in &mut msg.content {
        if block_has_inline_media(block) {
            *block = ContentBlock::text(MEDIA_UNSUPPORTED_PLACEHOLDER);
            changed = true;
        }
    }
    changed
}

#[async_trait]
impl ContextManager for NativeContextManager {
    fn name(&self) -> &str {
        "native"
    }

    async fn build_context(
        &self,
        session_id: &str,
        messages: &[Message],
        max_input_tokens: usize,
    ) -> Result<Vec<Message>> {
        let mut working = messages.to_vec();
        self.pruner.prune_messages(&mut working);

        if max_input_tokens > 0 && self.config.context_compact_config.enabled {
            let div = self.divisor();
            let ratio = self.config.context_compact_config.compact_threshold_ratio;
            let trigger = ((max_input_tokens as f64) * ratio).max(1.0) as usize;
            if estimate_messages_tokens(&working, div) > trigger {
                let _ = self.compact(session_id, &mut working, None).await?;
                // If still exceeding hard window, run overflow recovery
                if estimate_messages_tokens(&working, div) > max_input_tokens {
                    let _ = self.run_overflow_recovery(session_id, &mut working).await?;
                }
            }
        }
        Ok(working)
    }

    async fn on_save(&self, _session_id: &str, _messages: &[Message]) -> Result<()> {
        Ok(())
    }

    async fn compact(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
        instruction: Option<&str>,
    ) -> Result<CompactionResult> {
        let div = self.divisor();
        let original_count = messages.len();
        let original_tokens = estimate_messages_tokens(messages, div);

        // 1. Optional decision-model preview compaction
        if self.decision_compactor.is_enabled() {
            let dec = self
                .decision_compactor
                .compact(session_id, messages, None, self.offloader.as_ref(), div)
                .await?;
            if dec.changed && instruction.is_none() {
                return Ok(CompactionResult {
                    compacted: true,
                    original_count,
                    new_count: messages.len(),
                    original_tokens,
                    new_tokens: dec.tokens_after,
                    summary: Some(format!(
                        "Decision-compacted {} tool result(s)",
                        dec.compacted_call_ids.len()
                    )),
                });
            }
        }

        // 2. Prune tool outputs
        let pruned = self.pruner.prune_messages(messages);

        // 3. Compact middle completed turns (preserving leading system messages and active turn)
        let leading_sys = messages
            .iter()
            .take_while(|m| m.role == Some(Role::System))
            .count();
        let active_start = active_turn_start_index(messages).max(leading_sys);
        if active_start <= leading_sys + 1 {
            let new_tokens = estimate_messages_tokens(messages, div);
            return Ok(CompactionResult {
                compacted: pruned > 0 && new_tokens < original_tokens,
                original_count,
                new_count: messages.len(),
                original_tokens,
                new_tokens,
                summary: None,
            });
        }

        let middle = &messages[leading_sys..active_start];
        if let Some(ref off) = self.offloader {
            let _ = off.offload_context(session_id, middle);
        }

        let summary_text = if let Some(ref summarizer) = self.summarizer {
            let evidence = Self::build_deterministic_summary(middle, instruction);
            match summarizer.summarize(&evidence, &self.language, 1024).await {
                Ok(s) if !s.trim().is_empty() => s,
                _ => evidence,
            }
        } else {
            Self::build_deterministic_summary(middle, instruction)
        };

        let mut summary_msg = Message::user(summary_text.clone());
        summary_msg.status = RunStatus::Completed;
        let mut meta = BTreeMap::new();
        meta.insert(
            QWENPAW_MESSAGE_TAG_KEY.to_string(),
            Value::String(SCROLL_MEMORY_MESSAGE_TAG.to_string()),
        );
        summary_msg.metadata = Some(meta);

        let mut rebuilt = Vec::with_capacity(leading_sys + 1 + (messages.len() - active_start));
        rebuilt.extend_from_slice(&messages[..leading_sys]);
        rebuilt.push(summary_msg);
        let tail = remove_unpaired_tool_messages(messages[active_start..].to_vec());
        rebuilt.extend(tail);
        *messages = rebuilt;

        let new_tokens = estimate_messages_tokens(messages, div);
        if let Ok(mut st) = self.state.write() {
            st.last_summary = Some(summary_text.clone());
            st.compaction_count += 1;
        }

        Ok(CompactionResult {
            compacted: true,
            original_count,
            new_count: messages.len(),
            original_tokens,
            new_tokens,
            summary: Some(summary_text),
        })
    }

    async fn recover_from_overflow(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
    ) -> Result<bool> {
        let report = self.run_overflow_recovery(session_id, messages).await?;
        Ok(report.recovered)
    }

    fn export_state(&self) -> Option<Value> {
        self.state
            .read()
            .ok()
            .and_then(|s| serde_json::to_value(&*s).ok())
    }

    fn load_state(&self, state: &Value) -> Result<()> {
        let parsed: NativeState = serde_json::from_value(state.clone())?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| QwenPawError::AgentState("native context state lock poisoned".into()))?;
        *guard = parsed;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ScrollContextManager (`scroll/manager.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrollCompressStats {
    pub evicted: usize,
    pub pre_folded: usize,
    pub live_folded: usize,
    pub active_folded: usize,
    pub active_thinking_folded: usize,
    pub folded: usize,
}

#[derive(Debug)]
struct ScrollInner {
    session_id: String,
    agent_id: Option<String>,
    persisted_ids: HashSet<String>,
    persisted_tcids: HashSet<String>,
    seen_tool_result_ids: HashSet<String>,
    seen_thinking_block_ids: HashSet<String>,
    folded_thinking_block_ids: HashSet<String>,
    seq_by_tcid: HashMap<String, i64>,
    synthetic_ids: HashSet<String>,
    seq_by_id: HashMap<String, (i64, i64)>,
    model_turn_seq: HashMap<String, i64>,
    model_turn_nblk: HashMap<String, usize>,
    leaf_by_id: HashMap<String, Leaf>,
    index: EvictionIndex,
    continuation_summary: Option<ContinuationSummary>,
    summary_update_failed: bool,
    last_compress: ScrollCompressStats,
}

impl ScrollInner {
    fn new(session_id: String, agent_id: Option<String>) -> Self {
        Self {
            index: EvictionIndex::new(session_id.clone(), agent_id.clone()),
            session_id,
            agent_id,
            persisted_ids: HashSet::new(),
            persisted_tcids: HashSet::new(),
            seen_tool_result_ids: HashSet::new(),
            seen_thinking_block_ids: HashSet::new(),
            folded_thinking_block_ids: HashSet::new(),
            seq_by_tcid: HashMap::new(),
            synthetic_ids: HashSet::new(),
            seq_by_id: HashMap::new(),
            model_turn_seq: HashMap::new(),
            model_turn_nblk: HashMap::new(),
            leaf_by_id: HashMap::new(),
            continuation_summary: None,
            summary_update_failed: false,
            last_compress: ScrollCompressStats::default(),
        }
    }
}

/// Write-through + eviction-index + continuation-summary context manager.
pub struct ScrollContextManager {
    history: Arc<ScrollHistoryStore>,
    config: LightContextConfig,
    pruner: ToolResultPruner,
    offloader: Option<ToolOutputOffloader>,
    decision_compactor: DecisionCompactor,
    summarizer: Option<Arc<dyn ContextSummarizer>>,
    language: String,
    inner: Mutex<ScrollInner>,
}

impl std::fmt::Debug for ScrollContextManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrollContextManager")
            .field("history_path", &self.history.path())
            .finish()
    }
}

impl ScrollContextManager {
    pub fn new(history: Arc<ScrollHistoryStore>, session_id: impl Into<String>) -> Self {
        let session_id = session_id.into();
        let config = LightContextConfig::default();
        let pruner = ToolResultPruner::new(config.tool_result_pruning_config.clone(), None);
        let decision_compactor = DecisionCompactor::new(config.decision_compact_config.clone());
        Self {
            history,
            config,
            pruner,
            offloader: None,
            decision_compactor,
            summarizer: None,
            language: "en".to_string(),
            inner: Mutex::new(ScrollInner::new(session_id, None)),
        }
    }

    pub fn open_in_workspace(
        workspace_dir: impl AsRef<Path>,
        session_id: impl Into<String>,
        agent_id: Option<String>,
        config: LightContextConfig,
    ) -> Result<Self> {
        let ws = workspace_dir.as_ref();
        let history = Arc::new(ScrollHistoryStore::open_in_workspace(
            ws,
            &config.scroll_config.db_filename,
        )?);
        let offloader = if config.scroll_config.offload_dialog {
            Some(ToolOutputOffloader::from_workspace(ws, &config))
        } else {
            None
        };
        let pruner =
            ToolResultPruner::from_workspace(ws, config.tool_result_pruning_config.clone());
        let decision_compactor = DecisionCompactor::new(config.decision_compact_config.clone());
        let session_id = session_id.into();
        Ok(Self {
            history,
            config,
            pruner,
            offloader,
            decision_compactor,
            summarizer: None,
            language: "en".to_string(),
            inner: Mutex::new(ScrollInner::new(session_id, agent_id)),
        })
    }

    pub fn with_agent_id(self, agent_id: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.inner.lock() {
            let aid = Some(agent_id.into());
            guard.agent_id = aid.clone();
            guard.index = EvictionIndex::new(guard.session_id.clone(), aid);
        }
        self
    }

    pub fn with_config(mut self, config: LightContextConfig) -> Self {
        self.pruner = ToolResultPruner::new(
            config.tool_result_pruning_config.clone(),
            self.pruner.tool_results_dir.clone(),
        );
        self.decision_compactor = DecisionCompactor::new(config.decision_compact_config.clone());
        self.config = config;
        self
    }

    pub fn with_offloader(mut self, offloader: ToolOutputOffloader) -> Self {
        self.offloader = Some(offloader);
        self
    }

    pub fn with_summarizer(mut self, summarizer: Arc<dyn ContextSummarizer>) -> Self {
        self.summarizer = Some(summarizer);
        self
    }

    pub fn with_decision_evaluator(mut self, evaluator: Arc<dyn DecisionEvaluator>) -> Self {
        self.decision_compactor = self.decision_compactor.with_evaluator(evaluator);
        self
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = language.into();
        self
    }

    pub fn history(&self) -> &Arc<ScrollHistoryStore> {
        &self.history
    }

    pub fn describe_index(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.index.describe())
            .unwrap_or_default()
    }

    pub fn describe_summary(&self) -> String {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.continuation_summary.as_ref().map(|s| s.render()))
            .unwrap_or_default()
    }

    pub fn last_compress(&self) -> ScrollCompressStats {
        self.inner
            .lock()
            .map(|g| g.last_compress.clone())
            .unwrap_or_default()
    }

    /// Record tool result IDs that were included in a successful model invocation.
    pub fn acknowledge_tool_results(&self, call_ids: &[String]) {
        if let Ok(mut g) = self.inner.lock() {
            for cid in call_ids {
                if !cid.is_empty() {
                    g.seen_tool_result_ids.insert(cid.clone());
                }
            }
        }
    }

    /// Record thinking block IDs that were included in a successful model invocation.
    pub fn acknowledge_thinking_blocks(&self, block_ids: &[String]) {
        if let Ok(mut g) = self.inner.lock() {
            for bid in block_ids {
                if !bid.is_empty() {
                    g.seen_thinking_block_ids.insert(bid.clone());
                }
            }
        }
    }

    fn divisor(&self) -> f64 {
        let d = self.config.token_count_estimate_divisor;
        if d > 0.0 && d.is_finite() {
            d
        } else {
            DEFAULT_ESTIMATE_DIVISOR
        }
    }

    fn persist_messages(&self, session_id: &str, messages: &[Message]) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| QwenPawError::AgentState("scroll manager lock poisoned".into()))?;
        let eff_session = if session_id.is_empty() {
            guard.session_id.clone()
        } else {
            session_id.to_string()
        };
        let agent_id = guard.agent_id.clone();

        for msg in messages {
            if guard.synthetic_ids.contains(&msg.id) || is_scroll_memory_message(msg) {
                continue;
            }
            let role_str = match msg.role.unwrap_or(Role::User) {
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::System => "system",
                Role::Tool => "tool",
            };

            if is_tool_result_msg(msg) {
                let mut anon_pos = 0usize;
                for block in &msg.content {
                    let (tcid, tname, output_text) = match block {
                        ContentBlock::Data(d) => {
                            let cid = d
                                .data
                                .get("call_id")
                                .or_else(|| d.data.get("id"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    let fallback = format!("{}#anon{}", msg.id, anon_pos);
                                    anon_pos += 1;
                                    fallback
                                });
                            let name = d
                                .data
                                .get("name")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            let out = extract_data_output_string(&d.data);
                            (cid, name, out)
                        }
                        ContentBlock::Text(t) => {
                            let cid = msg
                                .extra
                                .get("tool_call_id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    let fallback = format!("{}#anon{}", msg.id, anon_pos);
                                    anon_pos += 1;
                                    fallback
                                });
                            (cid, None, t.text.clone())
                        }
                        _ => continue,
                    };

                    if guard.persisted_tcids.contains(&tcid) {
                        continue;
                    }
                    let blocks_json = serde_json::to_string(&vec![block])?;
                    let meta_json = msg
                        .metadata
                        .as_ref()
                        .and_then(|m| serde_json::to_string(m).ok());
                    let turn = NewHistoryTurn {
                        session_id: eff_session.clone(),
                        agent_id: agent_id.clone().unwrap_or_default(),
                        role: role_str.to_string(),
                        kind: "tool_result".to_string(),
                        content: output_text.clone(),
                        headline: None,
                        tool_name: tname,
                        call_id: Some(tcid.clone()),
                        dedup_key: Some(tcid.clone()),
                        metadata_json: meta_json,
                        token_count: estimate_tokens(&output_text) as i64,
                    };
                    let seq =
                        self.history
                            .append_full_entry(&turn, None, None, Some(&blocks_json))?;
                    guard.persisted_tcids.insert(tcid.clone());
                    guard.seq_by_tcid.insert(tcid, seq);
                    let entry_span = guard
                        .seq_by_id
                        .get(&msg.id)
                        .map(|&(lo, hi)| (lo.min(seq), hi.max(seq)))
                        .unwrap_or((seq, seq));
                    guard.seq_by_id.insert(msg.id.clone(), entry_span);
                }
                continue;
            }

            let nblk = msg.content.len();
            let text = msg.text_content();
            let headline = if msg.role == Some(Role::Assistant) {
                extract_headline(&text)
            } else {
                None
            };
            let calls = extract_tool_calls(msg);
            let last_call = calls.last().cloned();
            let (call_id, tool_name, tool_input_json) = match last_call {
                Some((cid, name, args)) => (
                    (!cid.is_empty()).then_some(cid),
                    (!name.is_empty()).then_some(name),
                    serde_json::to_string(&args).ok(),
                ),
                None => (None, None, None),
            };
            let blocks_json = serde_json::to_string(&msg.content).ok();
            let meta_json = msg
                .metadata
                .as_ref()
                .and_then(|m| serde_json::to_string(m).ok());

            if guard.persisted_ids.contains(&msg.id) {
                if let Some(&prev_seq) = guard.model_turn_seq.get(&msg.id) {
                    let prev_nblk = guard.model_turn_nblk.get(&msg.id).copied().unwrap_or(0);
                    let new_headline =
                        headline.is_some() && !guard.leaf_by_id.contains_key(&msg.id);
                    if nblk > prev_nblk || new_headline {
                        self.history.update_entry(
                            prev_seq,
                            Some(&text),
                            headline.as_deref(),
                            blocks_json.as_deref(),
                            call_id.as_deref(),
                            tool_name.as_deref(),
                            None,
                            tool_input_json.as_deref(),
                            meta_json.as_deref(),
                        )?;
                        guard.model_turn_nblk.insert(msg.id.clone(), nblk);
                        if let Some(hl) = headline {
                            guard.leaf_by_id.insert(
                                msg.id.clone(),
                                Leaf {
                                    seq: prev_seq,
                                    headline: hl,
                                },
                            );
                        }
                    }
                }
                continue;
            }

            let kind = if msg.role == Some(Role::Assistant) {
                "model_turn"
            } else {
                "context_msg"
            };
            let turn = NewHistoryTurn {
                session_id: eff_session.clone(),
                agent_id: agent_id.clone().unwrap_or_default(),
                role: role_str.to_string(),
                kind: kind.to_string(),
                content: text.clone(),
                headline: headline.clone(),
                tool_name,
                call_id,
                dedup_key: Some(msg.id.clone()),
                metadata_json: meta_json,
                token_count: estimate_message_tokens(msg, self.divisor()) as i64,
            };
            let seq = self.history.append_full_entry(
                &turn,
                tool_input_json.as_deref(),
                None,
                blocks_json.as_deref(),
            )?;
            guard.persisted_ids.insert(msg.id.clone());
            guard.model_turn_seq.insert(msg.id.clone(), seq);
            guard.model_turn_nblk.insert(msg.id.clone(), nblk);
            if let Some(hl) = headline {
                guard
                    .leaf_by_id
                    .insert(msg.id.clone(), Leaf { seq, headline: hl });
            }
            let entry_span = guard
                .seq_by_id
                .get(&msg.id)
                .map(|&(lo, hi)| (lo.min(seq), hi.max(seq)))
                .unwrap_or((seq, seq));
            guard.seq_by_id.insert(msg.id.clone(), entry_span);
        }

        Ok(())
    }

    fn pointer_stub(call_id: &str) -> String {
        if call_id.is_empty() {
            format!("{_FOLD_MARK} old tool result content cleared; recover with recall_history(op=\"search\", query=...)")
        } else {
            format!("{_FOLD_MARK} old tool result content cleared; recover with recall_history(op=\"recall_tool\", tool_call_id={call_id:?})")
        }
    }

    fn is_folded_output(text: &str) -> bool {
        text.starts_with(_FOLD_MARK) || text.starts_with(_RECALL_FOLD_MARK)
    }

    fn fold_tool_results(
        &self,
        messages: &mut [Message],
        seen_active_only: bool,
        media_only: bool,
        protect_recent: bool,
    ) -> usize {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return 0,
        };
        let active_start = active_turn_start_index(messages);
        let mut tool_positions: Vec<(usize, usize)> = Vec::new();
        for (mi, msg) in messages.iter().enumerate() {
            if guard.synthetic_ids.contains(&msg.id) || is_scroll_memory_message(msg) {
                continue;
            }
            if is_tool_result_msg(msg) {
                for (bi, _) in msg.content.iter().enumerate() {
                    tool_positions.push((mi, bi));
                }
            }
        }
        let protected_set: HashSet<(usize, usize)> = if protect_recent {
            let protected_from_pos = tool_positions
                .len()
                .saturating_sub(_PROTECTED_RECENT_TOOL_RESULTS);
            tool_positions[protected_from_pos..]
                .iter()
                .copied()
                .collect()
        } else {
            HashSet::new()
        };

        let mut folded = 0usize;
        for (mi, bi) in tool_positions {
            if protected_set.contains(&(mi, bi)) {
                continue;
            }
            let is_active = mi >= active_start;
            if seen_active_only && !is_active {
                continue;
            }
            if !seen_active_only && is_active {
                continue;
            }
            let msg = &mut messages[mi];
            let block = &mut msg.content[bi];
            let has_media = block_has_inline_media(block);
            if media_only && !has_media {
                continue;
            }

            match block {
                ContentBlock::Data(d) => {
                    let cid = d
                        .data
                        .get("call_id")
                        .or_else(|| d.data.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if (seen_active_only || has_media)
                        && (!guard.seen_tool_result_ids.contains(&cid)
                            || !guard.persisted_tcids.contains(&cid))
                    {
                        continue;
                    }
                    let out_str = extract_data_output_string(&d.data);
                    if Self::is_folded_output(&out_str) {
                        continue;
                    }
                    if !has_media && out_str.chars().count() <= _PRE_TRIM_MIN_CHARS {
                        continue;
                    }
                    let stub = Self::pointer_stub(&cid);
                    if out_str.len() > stub.len() || has_media {
                        if let Some(obj) = d.data.as_object_mut() {
                            obj.insert("output".to_string(), Value::String(stub));
                        }
                        folded += 1;
                    }
                }
                ContentBlock::Text(t) => {
                    if Self::is_folded_output(&t.text)
                        || t.text.chars().count() <= _PRE_TRIM_MIN_CHARS
                    {
                        continue;
                    }
                    let cid = msg
                        .extra
                        .get("tool_call_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if seen_active_only
                        && (!guard.seen_tool_result_ids.contains(cid)
                            || !guard.persisted_tcids.contains(cid))
                    {
                        continue;
                    }
                    let stub = Self::pointer_stub(cid);
                    if t.text.len() > stub.len() {
                        t.text = stub;
                        folded += 1;
                    }
                }
                _ if has_media => {
                    *block = ContentBlock::text(Self::pointer_stub(""));
                    folded += 1;
                }
                _ => {}
            }
        }
        folded
    }

    fn build_deterministic_continuation_summary(
        middle: &[Message],
        previous: Option<&ContinuationSummary>,
        covered_seq: (i64, i64),
        seq_by_id: &HashMap<String, (i64, i64)>,
        instruction: Option<&str>,
    ) -> ContinuationSummary {
        let mut active_task = previous.map(|p| p.active_task.clone()).unwrap_or_default();
        let mut current_state = previous
            .map(|p| p.current_state.clone())
            .unwrap_or_default();
        let mut constraints = previous.map(|p| p.constraints.clone()).unwrap_or_default();
        let decisions = previous.map(|p| p.decisions.clone()).unwrap_or_default();
        let mut open_work = previous.map(|p| p.open_work.clone()).unwrap_or_default();

        if let Some(hint) = instruction.map(str::trim).filter(|s| !s.is_empty()) {
            let safe = redact_secrets(hint);
            constraints.push(SummaryItem {
                text: safe,
                sources: vec![SummarySource::seq(covered_seq.0, covered_seq.1)],
            });
        }

        for msg in middle {
            let span = seq_by_id.get(&msg.id).copied().unwrap_or(covered_seq);
            let src = SummarySource::seq(span.0, span.1);
            let text = redact_secrets(&msg.text_content());
            let trimmed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            if trimmed.is_empty() {
                continue;
            }
            if is_real_user_message(msg) && active_task.is_empty() {
                active_task = trimmed.chars().take(160).collect();
            }
            if msg.role == Some(Role::Assistant) {
                if let Some(hl) = extract_headline(&text) {
                    current_state.push(SummaryItem {
                        text: redact_secrets(&hl),
                        sources: vec![src],
                    });
                    continue;
                }
            }
            if current_state.len() < 8 {
                let preview: String = trimmed.chars().take(180).collect();
                let prefix = match msg.role.unwrap_or(Role::User) {
                    Role::User => "User requested",
                    Role::Assistant => "Assistant progress",
                    Role::Tool => "Tool outcome",
                    Role::System => "System note",
                };
                current_state.push(SummaryItem {
                    text: format!("{prefix}: {preview}"),
                    sources: vec![src],
                });
            }
        }

        if active_task.is_empty() {
            active_task = "Continue archived conversation task".to_string();
        }
        if current_state.is_empty() {
            current_state.push(SummaryItem {
                text: "Older conversation turns were archived to Scroll history.".to_string(),
                sources: vec![SummarySource::seq(covered_seq.0, covered_seq.1)],
            });
        }
        if open_work.is_empty() {
            open_work.push(SummaryItem {
                text: "Proceed with the current live turn request.".to_string(),
                sources: vec![SummarySource::seq(covered_seq.0, covered_seq.1)],
            });
        }

        ContinuationSummary {
            covered_seq,
            active_task,
            status: "in_progress".to_string(),
            current_state,
            constraints,
            decisions,
            open_work,
            version: 1,
        }
    }

    async fn compact_with_budget(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
        max_input_tokens: usize,
        instruction: Option<&str>,
    ) -> Result<CompactionResult> {
        let div = self.divisor();
        let original_count = messages.len();
        let original_tokens = estimate_messages_tokens(messages, div);

        // 1. Durability first — persist live messages before any eviction.
        self.persist_messages(session_id, messages)?;

        // 2. Pre-fold completed tool results outside protected recent 5.
        let pre_folded = self.fold_tool_results(messages, false, false, true);
        let mut total_folded = pre_folded;
        let tokens_after_prefold = estimate_messages_tokens(messages, div);

        let ratio = self.config.context_compact_config.compact_threshold_ratio;
        let trigger = if max_input_tokens > 0 {
            ((max_input_tokens as f64) * ratio).max(1.0) as usize
        } else {
            0
        };

        if max_input_tokens > 0
            && pre_folded > 0
            && tokens_after_prefold <= trigger
            && instruction.is_none()
        {
            if let Ok(mut g) = self.inner.lock() {
                g.last_compress = ScrollCompressStats {
                    pre_folded,
                    folded: pre_folded,
                    ..ScrollCompressStats::default()
                };
            }
            return Ok(CompactionResult {
                compacted: true,
                original_count,
                new_count: messages.len(),
                original_tokens,
                new_tokens: tokens_after_prefold,
                summary: None,
            });
        }

        // 3. Pairing-safe split into leading system, evictable middle, and recent tail (+ active turn)
        let leading_sys = messages
            .iter()
            .take_while(|m| m.role == Some(Role::System))
            .count();

        let reserve_budget = if max_input_tokens > 0 {
            let req_res = (self.config.context_compact_config.reserve_threshold_ratio
                * max_input_tokens as f64) as usize;
            let min_recent = 10_000usize.min((max_input_tokens as f64 * 0.1) as usize);
            req_res.max(min_recent).min(40_000)
        } else {
            // Manual compaction without explicit token ceiling: evict completed turns prior to active turn
            0
        };

        let real_slice: Vec<Message> = messages[leading_sys..]
            .iter()
            .filter(|m| {
                !is_scroll_memory_message(m)
                    && self
                        .inner
                        .lock()
                        .map(|g| !g.synthetic_ids.contains(&m.id))
                        .unwrap_or(true)
            })
            .cloned()
            .collect();

        if real_slice.len() <= 1 {
            let cur_tokens = estimate_messages_tokens(messages, div);
            return Ok(CompactionResult {
                compacted: total_folded > 0,
                original_count,
                new_count: messages.len(),
                original_tokens,
                new_tokens: cur_tokens,
                summary: None,
            });
        }

        let active_start = active_turn_start_index(&real_slice);
        let mut tail_start = active_start;
        let mut tail_tokens = estimate_messages_tokens(&real_slice[active_start..], div);
        while tail_start > 0 && tail_tokens < reserve_budget {
            let prev_idx = tail_start - 1;
            let cand_tokens = estimate_message_tokens(&real_slice[prev_idx], div);
            if tail_tokens + cand_tokens > reserve_budget && tail_start < active_start {
                break;
            }
            tail_start = prev_idx;
            tail_tokens += cand_tokens;
        }
        // Repair dangling user boundary: never evict a user message while leaving its reply in tail
        while tail_start > 0 && real_slice[tail_start - 1].role == Some(Role::User) {
            if tail_start < active_start {
                // Pull the assistant reply forward into middle if it's completed, or pull user back into tail
                tail_start -= 1;
            } else {
                break;
            }
        }
        // Also never split inside a tool-call/result sequence
        while tail_start > 0 && is_tool_result_msg(&real_slice[tail_start]) {
            tail_start -= 1;
        }

        let middle = &real_slice[..tail_start];
        let mut tail = remove_unpaired_tool_messages(real_slice[tail_start..].to_vec());

        let mut evicted_count = 0usize;
        if !middle.is_empty() {
            if let Some(ref off) = self.offloader {
                let _ = off.offload_context(session_id, middle);
            }
            evicted_count = middle.len();

            let (new_span, prev_summary, seq_by_id, existing_seqs) = {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| QwenPawError::AgentState("scroll manager lock poisoned".into()))?;
                let mut leaves = Vec::new();
                let mut lo: Option<i64> = None;
                let mut hi: Option<i64> = None;
                for m in middle {
                    if let Some(&(mlo, mhi)) = g.seq_by_id.get(&m.id) {
                        lo = Some(lo.map_or(mlo, |cur| cur.min(mlo)));
                        hi = Some(hi.map_or(mhi, |cur| cur.max(mhi)));
                    }
                    if let Some(leaf) = g.leaf_by_id.get(&m.id) {
                        leaves.push(leaf.clone());
                    }
                }
                if let (Some(l), Some(h)) = (lo, hi) {
                    g.index.add_eviction(&leaves, l, h);
                }
                let span = lo.zip(hi);
                let prev = g.continuation_summary.clone();
                let map = g.seq_by_id.clone();
                let endpoints: HashSet<i64> = span
                    .map(|(a, b)| [a, b].into_iter().collect())
                    .unwrap_or_default();
                (span, prev, map, endpoints)
            };

            if let Some((span_lo, span_hi)) = new_span {
                let covered = match &prev_summary {
                    Some(prev) => (
                        prev.covered_seq.0.min(span_lo),
                        prev.covered_seq.1.max(span_hi),
                    ),
                    None => (span_lo, span_hi),
                };

                let mut updated_summary: Option<ContinuationSummary> = None;
                if let Some(ref summarizer) = self.summarizer {
                    let archived_preview = middle
                        .iter()
                        .map(|m| redact_secrets(&m.text_content()))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let prompt = build_update_prompt(
                        prev_summary.is_some(),
                        prev_summary.as_ref(),
                        &archived_preview,
                        covered,
                        &[],
                        instruction.unwrap_or(""),
                        &self.language,
                    );
                    if let Ok(raw) = summarizer.summarize(&prompt, &self.language, 2000).await {
                        if raw.len() <= _SUMMARY_HARD_MAX_CHARS {
                            if let Some(cand) = parse_plain_markdown(&raw, covered) {
                                let db_seqs = self
                                    .history
                                    .existing_seqs(&existing_seqs)
                                    .unwrap_or_default();
                                let mut all_seqs = db_seqs;
                                all_seqs.insert(covered.0);
                                all_seqs.insert(covered.1);
                                let issues = cand.validate_quality(&archived_preview, &all_seqs);
                                if issues.is_empty() {
                                    updated_summary = Some(cand);
                                }
                            }
                        }
                    }
                }

                let summary_to_store = updated_summary.unwrap_or_else(|| {
                    Self::build_deterministic_continuation_summary(
                        middle,
                        prev_summary.as_ref(),
                        covered,
                        &seq_by_id,
                        instruction,
                    )
                });

                if let Ok(mut g) = self.inner.lock() {
                    g.continuation_summary = Some(summary_to_store);
                    g.summary_update_failed = false;
                }
            }

            // Rebuild context = [leading_system] + [memory placeholder] + tail
            let placeholder = {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| QwenPawError::AgentState("scroll manager lock poisoned".into()))?;
                let detail_budget = if max_input_tokens > 0 {
                    ((max_input_tokens as f64 * 0.05) as usize).clamp(512, 16_000)
                } else {
                    4096
                };
                let memory_text = if let Some(ref summary) = g.continuation_summary {
                    let body = format!(
                        "{}\n\n{}\n{}",
                        g.index.render(false, false, Some(detail_budget)),
                        summary.render_background(g.summary_update_failed, false),
                        render_live_turn_banner()
                    );
                    format!("<system-info>\n{body}\n</system-info>")
                } else {
                    g.index.render(true, true, Some(detail_budget))
                };
                let mut ph = Message::user(memory_text);
                ph.status = RunStatus::Completed;
                let mut meta = BTreeMap::new();
                meta.insert(
                    QWENPAW_MESSAGE_TAG_KEY.to_string(),
                    Value::String(SCROLL_MEMORY_MESSAGE_TAG.to_string()),
                );
                ph.metadata = Some(meta);
                g.synthetic_ids.insert(ph.id.clone());
                ph
            };

            let mut rebuilt = Vec::with_capacity(leading_sys + 1 + tail.len());
            rebuilt.extend_from_slice(&messages[..leading_sys]);
            rebuilt.push(placeholder);
            rebuilt.append(&mut tail);
            *messages = rebuilt;
        }

        // 4. Pressure-fold remaining tool results if still over trigger
        let mut live_folded = 0usize;
        if max_input_tokens > 0
            && estimate_messages_tokens(messages, div) > trigger.max(reserve_budget)
        {
            live_folded = self.fold_tool_results(messages, false, false, true);
            total_folded += live_folded;
        }

        let new_tokens = estimate_messages_tokens(messages, div);
        let summary_desc = self.describe_index();
        if let Ok(mut g) = self.inner.lock() {
            g.last_compress = ScrollCompressStats {
                evicted: evicted_count,
                pre_folded,
                live_folded,
                active_folded: 0,
                active_thinking_folded: 0,
                folded: total_folded,
            };
        }

        Ok(CompactionResult {
            compacted: evicted_count > 0 || total_folded > 0,
            original_count,
            new_count: messages.len(),
            original_tokens,
            new_tokens,
            summary: (!summary_desc.is_empty()).then_some(summary_desc),
        })
    }

    /// Execute explicit 3-stage overflow recovery on `ScrollContextManager`.
    pub async fn run_overflow_recovery(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
    ) -> Result<OverflowRecoveryReport> {
        let div = self.divisor();
        let tokens_before = estimate_messages_tokens(messages, div);
        let mut stages = Vec::new();

        self.persist_messages(session_id, messages)?;

        // Stage 1: Fold completed tool results + inline media
        stages.push(OverflowRecoveryStage::PruneAndFoldCompleted);
        let f1 = self.fold_tool_results(messages, false, false, true);
        let mut total_folded = f1;
        let after_s1 = estimate_messages_tokens(messages, div);
        if f1 > 0 && after_s1 < tokens_before {
            if let Ok(mut g) = self.inner.lock() {
                g.last_compress.pre_folded += f1;
                g.last_compress.folded += f1;
            }
            return Ok(OverflowRecoveryReport {
                recovered: true,
                stages_run: stages,
                tokens_before,
                tokens_after: after_s1,
            });
        }

        // Stage 2: Evict middle turns into EvictionIndex + ContinuationSummary
        stages.push(OverflowRecoveryStage::EvictMiddleAndFoldThinking);
        let comp = self
            .compact_with_budget(session_id, messages, 0, None)
            .await?;
        if comp.compacted && comp.new_tokens < tokens_before {
            return Ok(OverflowRecoveryReport {
                recovered: true,
                stages_run: stages,
                tokens_before,
                tokens_after: comp.new_tokens,
            });
        }

        // Stage 3: Fold seen active-turn tool results + inline media, then emergency tail trim
        stages.push(OverflowRecoveryStage::FoldActiveAndEmergencyTrim);
        let f3 = self.fold_tool_results(messages, true, false, false);
        total_folded += f3;
        for msg in messages.iter_mut() {
            if msg.role != Some(Role::System) && !is_scroll_memory_message(msg) {
                strip_inline_media_in_message(msg);
            }
        }
        let active_start = active_turn_start_index(messages);
        if messages.len() > 2 {
            let mut trimmed = Vec::with_capacity(messages.len());
            let mut dropped = false;
            for (idx, msg) in messages.iter().enumerate() {
                if !dropped
                    && msg.role != Some(Role::System)
                    && !is_scroll_memory_message(msg)
                    && idx < active_start
                {
                    dropped = true;
                    continue;
                }
                trimmed.push(msg.clone());
            }
            *messages = remove_unpaired_tool_messages(trimmed);
        }

        let tokens_after = estimate_messages_tokens(messages, div);
        if let Ok(mut g) = self.inner.lock() {
            g.last_compress.active_folded += f3;
            g.last_compress.folded += total_folded;
        }
        Ok(OverflowRecoveryReport {
            recovered: tokens_after < tokens_before,
            stages_run: stages,
            tokens_before,
            tokens_after,
        })
    }
}

#[async_trait]
impl ContextManager for ScrollContextManager {
    fn name(&self) -> &str {
        "scroll"
    }

    async fn build_context(
        &self,
        session_id: &str,
        messages: &[Message],
        max_input_tokens: usize,
    ) -> Result<Vec<Message>> {
        let mut working = messages.to_vec();
        self.persist_messages(session_id, &working)?;

        if max_input_tokens > 0 && self.config.context_compact_config.enabled {
            let div = self.divisor();
            let ratio = self.config.context_compact_config.compact_threshold_ratio;
            let trigger = (max_input_tokens as f64) * ratio;
            let tokens = estimate_messages_tokens(&working, div) as f64;
            if tokens > trigger {
                let _ = self
                    .compact_with_budget(session_id, &mut working, max_input_tokens, None)
                    .await?;
                let reserve_limit = max_input_tokens.saturating_sub(
                    ((max_input_tokens as f64) * _OUTPUT_RESERVE_RATIO)
                        .round()
                        .min(_MAX_OUTPUT_RESERVE_TOKENS as f64) as usize,
                );
                if estimate_messages_tokens(&working, div) > reserve_limit.max(1) {
                    let _ = self.run_overflow_recovery(session_id, &mut working).await?;
                }
            }
        }
        Ok(working)
    }

    async fn on_save(&self, session_id: &str, messages: &[Message]) -> Result<()> {
        self.persist_messages(session_id, messages)
    }

    async fn compact(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
        instruction: Option<&str>,
    ) -> Result<CompactionResult> {
        self.compact_with_budget(session_id, messages, 0, instruction)
            .await
    }

    async fn recover_from_overflow(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
    ) -> Result<bool> {
        let report = self.run_overflow_recovery(session_id, messages).await?;
        Ok(report.recovered)
    }

    fn export_state(&self) -> Option<Value> {
        let g = self.inner.lock().ok()?;
        let mut persisted_ids: Vec<&String> = g.persisted_ids.iter().collect();
        persisted_ids.sort();
        let mut persisted_tcids: Vec<&String> = g.persisted_tcids.iter().collect();
        persisted_tcids.sort();
        let mut seen_tcids: Vec<&String> = g.seen_tool_result_ids.iter().collect();
        seen_tcids.sort();
        let mut seen_think: Vec<&String> = g.seen_thinking_block_ids.iter().collect();
        seen_think.sort();
        let mut folded_think: Vec<&String> = g.folded_thinking_block_ids.iter().collect();
        folded_think.sort();
        let mut synthetic: Vec<&String> = g.synthetic_ids.iter().collect();
        synthetic.sort();

        let seq_by_id: BTreeMap<&String, [i64; 2]> = g
            .seq_by_id
            .iter()
            .map(|(k, &(lo, hi))| (k, [lo, hi]))
            .collect();
        let leaf_by_id: BTreeMap<&String, Value> = g
            .leaf_by_id
            .iter()
            .map(|(k, lf)| (k, json!([lf.seq, lf.headline])))
            .collect();

        Some(json!({
            "session_id": g.session_id,
            "agent_id": g.agent_id,
            "persisted_ids": persisted_ids,
            "persisted_tcids": persisted_tcids,
            "seen_tool_result_ids": seen_tcids,
            "seen_thinking_block_ids": seen_think,
            "folded_thinking_block_ids": folded_think,
            "seq_by_tcid": g.seq_by_tcid,
            "synthetic_ids": synthetic,
            "seq_by_id": seq_by_id,
            "model_turn_seq": g.model_turn_seq,
            "model_turn_nblk": g.model_turn_nblk,
            "leaf_by_id": leaf_by_id,
            "index": g.index.to_dict(),
            "continuation_summary": g.continuation_summary.as_ref().map(|s| s.to_dict()),
            "summary_update_failed": g.summary_update_failed,
        }))
    }

    fn load_state(&self, state: &Value) -> Result<()> {
        let obj = state
            .as_object()
            .ok_or_else(|| QwenPawError::Validation("scroll state must be a JSON object".into()))?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| QwenPawError::AgentState("scroll manager lock poisoned".into()))?;

        if let Some(sid) = obj.get("session_id").and_then(Value::as_str) {
            g.session_id = sid.to_string();
        }
        if let Some(aid) = obj.get("agent_id").and_then(Value::as_str) {
            g.agent_id = Some(aid.to_string());
        }
        let read_str_set = |key: &str| -> HashSet<String> {
            obj.get(key)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        g.persisted_ids = read_str_set("persisted_ids");
        g.persisted_tcids = read_str_set("persisted_tcids");
        g.seen_tool_result_ids = read_str_set("seen_tool_result_ids");
        g.seen_thinking_block_ids = read_str_set("seen_thinking_block_ids");
        g.folded_thinking_block_ids = read_str_set("folded_thinking_block_ids");
        g.synthetic_ids = read_str_set("synthetic_ids");

        if let Some(map) = obj.get("seq_by_tcid").and_then(Value::as_object) {
            g.seq_by_tcid = map
                .iter()
                .filter_map(|(k, v)| v.as_i64().map(|s| (k.clone(), s)))
                .collect();
        }
        if let Some(map) = obj.get("seq_by_id").and_then(Value::as_object) {
            g.seq_by_id = map
                .iter()
                .filter_map(|(k, v)| {
                    let arr = v.as_array()?;
                    if arr.len() == 2 {
                        Some((k.clone(), (arr[0].as_i64()?, arr[1].as_i64()?)))
                    } else {
                        None
                    }
                })
                .collect();
        }
        if let Some(map) = obj.get("model_turn_seq").and_then(Value::as_object) {
            g.model_turn_seq = map
                .iter()
                .filter_map(|(k, v)| v.as_i64().map(|s| (k.clone(), s)))
                .collect();
        }
        if let Some(map) = obj.get("model_turn_nblk").and_then(Value::as_object) {
            g.model_turn_nblk = map
                .iter()
                .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n as usize)))
                .collect();
        }
        if let Some(map) = obj.get("leaf_by_id").and_then(Value::as_object) {
            g.leaf_by_id = map
                .iter()
                .filter_map(|(k, v)| {
                    let arr = v.as_array()?;
                    if arr.len() == 2 {
                        Some((
                            k.clone(),
                            Leaf {
                                seq: arr[0].as_i64()?,
                                headline: arr[1].as_str()?.to_string(),
                            },
                        ))
                    } else {
                        None
                    }
                })
                .collect();
        }
        if let Some(idx_val) = obj.get("index") {
            g.index = EvictionIndex::from_dict(idx_val)?;
        }
        if let Some(sum_val) = obj.get("continuation_summary") {
            g.continuation_summary = if sum_val.is_null() {
                None
            } else {
                ContinuationSummary::from_dict(sum_val)
            };
        }
        g.summary_update_failed = obj
            .get("summary_update_failed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(())
    }
}

/// Convenience date parser used by history search date filters.
pub fn parse_iso_calendar_date(raw: &str) -> Result<NaiveDate> {
    if let Ok(d) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        return Ok(d);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(dt.date_naive());
    }
    Err(QwenPawError::Validation(format!(
        "invalid ISO date or timestamp: {raw}"
    )))
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_tool_call_msg(call_id: &str, name: &str, args: Value) -> Message {
        let mut msg = Message::new();
        msg.r#type = MessageType::FunctionCall;
        msg.role = Some(Role::Assistant);
        msg.content = vec![ContentBlock::data(json!({
            "type": "tool_call",
            "call_id": call_id,
            "name": name,
            "arguments": args,
        }))];
        msg.status = RunStatus::Completed;
        msg
    }

    fn make_tool_result_msg(call_id: &str, name: &str, output: &str) -> Message {
        let mut msg = Message::new();
        msg.r#type = MessageType::FunctionCallOutput;
        msg.role = Some(Role::Tool);
        msg.content = vec![ContentBlock::data(json!({
            "type": "tool_result",
            "call_id": call_id,
            "name": name,
            "output": output,
        }))];
        msg.status = RunStatus::Completed;
        msg
    }

    #[test]
    fn scroll_history_store_schema_dedup_fts5_cjk_and_purge() {
        let tmp = tempdir().unwrap();
        let store = ScrollHistoryStore::open_in_workspace(tmp.path(), "").unwrap();
        assert!(store.path().ends_with("history.db"));
        assert!(store.fts_enabled());
        store.check_integrity().unwrap();

        // Verify exact 15 columns and PRAGMA user_version = 1
        {
            let conn = store.conn.lock().unwrap();
            let ver: i32 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ver, 1);

            let mut stmt = conn
                .prepare("PRAGMA table_info(conversation_history)")
                .unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(
                cols,
                vec![
                    "seq",
                    "session_id",
                    "agent_id",
                    "kind",
                    "role",
                    "name",
                    "content",
                    "tool_call_id",
                    "tool_input",
                    "tool_state",
                    "headline",
                    "blocks",
                    "metadata",
                    "created_at",
                    "dedup_key",
                ]
            );
        }

        let seq1 = store
            .append_turn(&NewHistoryTurn {
                session_id: "s1".into(),
                agent_id: "default".into(),
                role: "user".into(),
                kind: "context_msg".into(),
                content: "Investigate aquarium filtration pumps".into(),
                headline: None,
                tool_name: None,
                call_id: None,
                dedup_key: Some("msg-1".into()),
                metadata_json: None,
                token_count: 10,
            })
            .unwrap();
        // Idempotent dedup_key returns same seq
        let seq1_dup = store
            .append_turn(&NewHistoryTurn {
                session_id: "s1".into(),
                agent_id: "default".into(),
                role: "user".into(),
                kind: "context_msg".into(),
                content: "Duplicate".into(),
                headline: None,
                tool_name: None,
                call_id: None,
                dedup_key: Some("msg-1".into()),
                metadata_json: None,
                token_count: 10,
            })
            .unwrap();
        assert_eq!(seq1, seq1_dup);

        // Recall tool turns are durable but excluded from FTS search
        let _recall_seq = store
            .append_turn(&NewHistoryTurn {
                session_id: "s1".into(),
                agent_id: "default".into(),
                role: "tool".into(),
                kind: "tool_result".into(),
                content: "aquarium recall query".into(),
                headline: None,
                tool_name: Some("recall_history".into()),
                call_id: Some("call_rec_1".into()),
                dedup_key: Some("call_rec_1".into()),
                metadata_json: None,
                token_count: 5,
            })
            .unwrap();

        let seq3 = store
            .append_turn(&NewHistoryTurn {
                session_id: "s1".into(),
                agent_id: "default".into(),
                role: "assistant".into(),
                kind: "model_turn".into(),
                content: "项目的截止日期是周二".into(),
                headline: Some("deadline set".into()),
                tool_name: None,
                call_id: None,
                dedup_key: Some("msg-3".into()),
                metadata_json: None,
                token_count: 12,
            })
            .unwrap();

        let seq4 = store
            .append_turn(&NewHistoryTurn {
                session_id: "s1".into(),
                agent_id: "default".into(),
                role: "tool".into(),
                kind: "tool_result".into(),
                content: "pump pressure nominal".into(),
                headline: None,
                tool_name: Some("read_file".into()),
                call_id: Some("call_42".into()),
                dedup_key: Some("call_42".into()),
                metadata_json: None,
                token_count: 6,
            })
            .unwrap();
        assert!(seq4 > seq3);

        // FTS5 search matches English & excludes recall_history
        let hits = store
            .search("aquarium OR goldfish", Some("default"), 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seq, seq1);

        // CJK falls back cleanly to LIKE
        let cjk_hits = store.search("截止日期", Some("default"), 10).unwrap();
        assert_eq!(cjk_hits.len(), 1);
        assert_eq!(cjk_hits[0].seq, seq3);

        // expand_span and recall_tool
        let expanded = store.expand_span("s1", seq1, seq4).unwrap();
        assert_eq!(expanded.len(), 4);
        let recalled = store.recall_tool("s1", "call_42").unwrap().unwrap();
        assert_eq!(recalled.content, "pump pressure nominal");

        // migrations table
        assert!(!store.migration_complete("default", "v1").unwrap());
        store.complete_migration("default", "v1").unwrap();
        assert!(store.migration_complete("default", "v1").unwrap());

        store.check_integrity().unwrap();

        // Purge with future cutoff removes all 4 rows cleanly (including FTS triggers)
        let dry = store.purge("2999-01-01T00:00:00Z", true, -1, None).unwrap();
        assert_eq!(dry, 4);
        let purged = store
            .purge("2999-01-01T00:00:00Z", false, -1, None)
            .unwrap();
        assert_eq!(purged, 4);
        assert_eq!(store.count("s1").unwrap(), 0);
        store.check_integrity().unwrap();
    }

    #[test]
    fn eviction_index_tier_carry_budget_and_roundtrip() {
        let mut idx = EvictionIndex::new("s1", Some("default".into()));
        assert!(idx.is_empty());

        // Add 10 evictions -> triggers carry at _TIER_CAP (10):
        // Tier 0 keeps newest 1 block, Tier 1 gets 1 collapsed block of 9 lines.
        for i in 0..10 {
            let lo = i * 2 + 1;
            let hi = lo + 1;
            idx.add_eviction(
                &[Leaf {
                    seq: hi,
                    headline: format!("task {i} | done"),
                }],
                lo,
                hi,
            );
        }
        assert_eq!(idx.tiers().len(), 2);
        assert_eq!(idx.tiers()[0].len(), 1);
        assert_eq!(idx.tiers()[1].len(), 1);
        assert_eq!(idx.tiers()[1][0].lines.len(), 9);

        let rendered = idx.render(true, true, None);
        assert!(rendered.contains("[context compressed]"));
        assert!(rendered.contains("Tier 1 (older msgs)"));
        assert!(rendered.contains("Tier 0 (recently compressed)"));
        assert!(rendered.contains("END OF ARCHIVED INDEX"));
        assert!(rendered.contains("CURRENT LIVE TURN"));

        // Tight budgets degrade through endpoint tier lines then global span cleanly
        let endpoint_render = idx.render(false, false, Some(220));
        assert!(endpoint_render.contains("details folded"));
        let compact_render = idx.render(false, false, Some(100));
        assert!(compact_render.contains("Archived index (details folded to fit context)"));
        assert!(compact_render.contains("seq 1–20"));

        // Serialization round-trip
        let json_val = idx.to_dict();
        let restored = EvictionIndex::from_dict(&json_val).unwrap();
        assert_eq!(restored, idx);
    }

    #[test]
    fn continuation_summary_parsing_validation_and_secret_redaction() {
        let raw_md = r#"```markdown
## Active Task
Fix Scroll FTS5 indexing for CJK queries
Status: in_progress

## Current State
- Added LIKE fallback for CJK queries in memoryspace [seq:1-4]
- Verified unit tests pass for HTTP 200 and commit deadbeef1

## Constraints
- Never store bearer tokens or secrets

## Decisions
- Use FTS5 for Latin words and LIKE for CJK

## Open Work
- Wire `ScrollContextManager` into `AgentRuntime`
```"#;

        let summary = parse_plain_markdown(raw_md, (1, 10)).unwrap();
        assert_eq!(summary.status, "in_progress");
        assert_eq!(summary.current_state.len(), 2);
        // Model-emitted [seq:1-4] was stripped & replaced by code-managed (1, 10)
        assert_eq!(
            summary.current_state[0].sources,
            vec![SummarySource::seq(1, 10)]
        );

        let evidence =
            "CJK queries commit deadbeef1 in memoryspace ScrollContextManager AgentRuntime";
        let existing = HashSet::from([1, 10]);
        let issues = summary.validate_quality(evidence, &existing);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");

        // Invented identifier is caught
        let bad_issues = summary.validate_quality("no commit sha here", &existing);
        assert!(bad_issues
            .iter()
            .any(|i| i.contains("identifiers not present in evidence")));

        // Secret redaction
        let leaked = "token=supersecret12345 and Bearer abcdefghijklmnop";
        let redacted = redact_secrets(leaked);
        assert!(!contains_secret(&redacted));
        assert!(redacted.contains("[secret redacted]"));
    }

    #[test]
    fn headline_extraction_and_delta_stripping() {
        let full = "All tests pass.\n\n⟦ rust context | done: FTS5 + tests ⟧";
        assert_eq!(
            extract_headline(full).as_deref(),
            Some("rust context | done: FTS5 + tests")
        );
        assert_eq!(strip_headline(full), "All tests pass.");

        // Streaming across chunk boundaries
        let mut st = HeadlineDeltaState::default();
        let mut vis = String::new();
        for chunk in ["Hello ", "world\n", "<!-- ⟦", " step ", "done ⟧", " -->"] {
            vis.push_str(&strip_headline_delta(chunk, &mut st));
        }
        vis.push_str(&flush_headline_delta(&mut st));
        assert_eq!(vis.trim(), "Hello world");
    }

    #[test]
    fn tool_result_pruner_and_offloader_enforce_tiered_limits() {
        let tmp = tempdir().unwrap();
        let cfg = ToolResultPruningConfig {
            enabled: true,
            pruning_recent_n: 1,
            pruning_old_msg_max_bytes: 120,
            pruning_recent_msg_max_bytes: 600,
            ..ToolResultPruningConfig::default()
        };
        let pruner = ToolResultPruner::from_workspace(tmp.path(), cfg);

        let big_old = (0..30)
            .map(|i| format!("old line {i}\n"))
            .collect::<String>();
        let big_md = (0..30)
            .map(|i| format!("md line {i}\n"))
            .collect::<String>();
        let big_recent = (0..80)
            .map(|i| format!("recent line {i}\n"))
            .collect::<String>();

        let mut msgs = vec![
            make_tool_call_msg("c_old", "execute_shell_command", json!({"command": "ls"})),
            make_tool_result_msg("c_old", "execute_shell_command", &big_old),
            make_tool_call_msg("c_md", "read_file", json!({"file_path": "README.md"})),
            make_tool_result_msg("c_md", "read_file", &big_md),
            make_tool_call_msg("c_recent", "read_file", json!({"file_path": "main.rs"})),
            make_tool_result_msg("c_recent", "read_file", &big_recent),
        ];

        let pruned = pruner.prune_messages(&mut msgs);
        assert!(pruned >= 2);
        let old_out = extract_data_output_string(match &msgs[1].content[0] {
            ContentBlock::Data(d) => &d.data,
            _ => unreachable!(),
        });
        assert!(old_out.contains(TRUNCATION_NOTICE_MARKER));
        // Exempt .md file kept up to recent limit (600 bytes > ~270 bytes of big_md)
        let md_out = extract_data_output_string(match &msgs[3].content[0] {
            ContentBlock::Data(d) => &d.data,
            _ => unreachable!(),
        });
        assert!(!md_out.contains(TRUNCATION_NOTICE_MARKER));
        let recent_out = extract_data_output_string(match &msgs[5].content[0] {
            ContentBlock::Data(d) => &d.data,
            _ => unreachable!(),
        });
        assert!(recent_out.contains(TRUNCATION_NOTICE_MARKER));

        // Verify offload file exists on disk
        let tool_files: Vec<_> = fs::read_dir(tmp.path().join("tool_results"))
            .unwrap()
            .collect();
        assert!(!tool_files.is_empty());

        // Offloader dialog JSONL & dedup tool result
        let offloader =
            ToolOutputOffloader::new(tmp.path().join("dialog"), tmp.path().join("tool_results"));
        let dialog_path = offloader
            .offload_context("s1", &msgs[..2])
            .unwrap()
            .unwrap();
        assert!(dialog_path.is_file());
        let dedup1 = offloader
            .offload_tool_result("s1", "c_old", "payload", true)
            .unwrap();
        let dedup2 = offloader
            .offload_tool_result("s1", "c_old", "payload", true)
            .unwrap();
        assert_eq!(dedup1, dedup2);
    }

    struct MockDecisionEvaluator;

    #[async_trait]
    impl DecisionEvaluator for MockDecisionEvaluator {
        async fn evaluate(
            &self,
            _goal: &str,
            candidates: &[DecisionCandidate],
            _messages: &[Message],
        ) -> Result<Vec<DecisionAction>> {
            Ok(candidates
                .iter()
                .map(|c| DecisionAction::Preview {
                    call_id: c.call_id.clone(),
                    probability: 0.02,
                    source_ref: c.source_ref.clone(),
                })
                .collect())
        }
    }

    #[tokio::test]
    async fn decision_compactor_native_and_scroll_overflow_recovery_work() {
        let tmp = tempdir().unwrap();
        let offloader =
            ToolOutputOffloader::new(tmp.path().join("dialog"), tmp.path().join("tool_results"));
        let dec_cfg = DecisionCompactConfig {
            enabled: true,
            preserve_recent_messages: 2,
            preview_chars: 40,
            ..Default::default()
        };

        let compactor =
            DecisionCompactor::new(dec_cfg).with_evaluator(Arc::new(MockDecisionEvaluator));
        let large_output = "A".repeat(1200);
        let mut msgs = vec![
            Message::user("Old request"),
            make_tool_call_msg(
                "call_1",
                "execute_shell_command",
                json!({"command": "cat log"}),
            ),
            make_tool_result_msg("call_1", "execute_shell_command", &large_output),
            Message::assistant("Done"),
            Message::user("Latest active request"),
        ];
        let outcome = compactor
            .compact("s1", &mut msgs, None, Some(&offloader), 4.0)
            .await
            .unwrap();
        assert!(outcome.changed);
        assert!(outcome.tokens_after < outcome.tokens_before);
        assert_eq!(outcome.compacted_call_ids, vec!["call_1".to_string()]);
        assert_eq!(
            msgs[2]
                .metadata
                .as_ref()
                .and_then(|m| m.get(DECISION_COMPACTED_META_KEY))
                .and_then(Value::as_bool),
            Some(true)
        );

        // ScrollContextManager end-to-end: on_save, compact, overflow recovery, checkpoint round-trip
        let mut lcc = LightContextConfig {
            strategy: "scroll".into(),
            ..Default::default()
        };
        lcc.context_compact_config.compact_threshold_ratio = 0.5;
        let scroll = ScrollContextManager::open_in_workspace(
            tmp.path(),
            "s-scroll",
            Some("default".into()),
            lcc,
        )
        .unwrap();

        let mut convo = vec![
            Message::user("First user question about billing"),
            Message::assistant("Checked billing.\n\n⟦ billing | done: checked invoices ⟧"),
            make_tool_call_msg("c1", "read_file", json!({"file_path": "bill.csv"})),
            make_tool_result_msg("c1", "read_file", &"row\n".repeat(400)),
            Message::user("Second user question about tax"),
            Message::assistant("Checked tax.\n\n⟦ tax | done: verified rates ⟧"),
            Message::user("Current active task: summarize both"),
        ];
        scroll.on_save("s-scroll", &convo).await.unwrap();
        assert!(scroll.history().count("s-scroll").unwrap() >= 6);

        let rebuilt = scroll.build_context("s-scroll", &convo, 600).await.unwrap();
        assert!(rebuilt.len() <= convo.len());
        assert!(rebuilt.iter().any(is_scroll_memory_message));
        assert!(rebuilt
            .iter()
            .any(|m| m.text_content().contains("Current active task")));

        // Export & reload checkpoint state
        let checkpoint = scroll.export_state().unwrap();
        let scroll_reloaded = ScrollContextManager::open_in_workspace(
            tmp.path(),
            "s-scroll",
            Some("default".into()),
            LightContextConfig::default(),
        )
        .unwrap();
        scroll_reloaded.load_state(&checkpoint).unwrap();
        assert_eq!(scroll_reloaded.describe_index(), scroll.describe_index());

        // 3-stage overflow recovery on NativeContextManager
        let native = NativeContextManager::with_config(
            Some(tmp.path().to_path_buf()),
            LightContextConfig::default(),
        );
        let mut native_msgs = convo.clone();
        native_msgs[3] = make_tool_result_msg("c1", "read_file", &"x".repeat(4000));
        let report = native
            .run_overflow_recovery("s-nat", &mut native_msgs)
            .await
            .unwrap();
        assert!(report.recovered);
        assert!(!report.stages_run.is_empty());
        assert!(report.tokens_after < report.tokens_before);

        // Acknowledge active-turn tool result and recover overflow on Scroll
        scroll.acknowledge_tool_results(&["c_act".to_string()]);
        convo.push(make_tool_call_msg(
            "c_act",
            "execute_shell_command",
            json!({}),
        ));
        convo.push(make_tool_result_msg(
            "c_act",
            "execute_shell_command",
            &"z".repeat(4000),
        ));
        scroll.on_save("s-scroll", &convo).await.unwrap();
        let scroll_report = scroll
            .run_overflow_recovery("s-scroll", &mut convo)
            .await
            .unwrap();
        assert!(scroll_report.recovered);
    }

    struct BadSourceDecisionEvaluator;

    #[async_trait]
    impl DecisionEvaluator for BadSourceDecisionEvaluator {
        async fn evaluate(
            &self,
            _goal: &str,
            candidates: &[DecisionCandidate],
            _messages: &[Message],
        ) -> Result<Vec<DecisionAction>> {
            Ok(candidates
                .iter()
                .map(|c| DecisionAction::Preview {
                    call_id: c.call_id.clone(),
                    probability: 0.01,
                    source_ref: "invented_wrong_path".into(),
                })
                .collect())
        }
    }

    struct MockSummarizer;

    #[async_trait]
    impl ContextSummarizer for MockSummarizer {
        async fn summarize(
            &self,
            _prompt: &str,
            _language: &str,
            _max_tokens: usize,
        ) -> Result<String> {
            Ok(
                "## Active Task\nComplete context persistence\nStatus: in_progress\n\n## Current State\n- Persisted billing checks\n\n## Constraints\n- Keep active turn intact\n\n## Decisions\n- Use Scroll index\n\n## Open Work\n- Summarize both reports"
                    .to_string(),
            )
        }
    }

    #[tokio::test]
    async fn decision_rollback_pairing_safety_and_scroll_summarizer_work() {
        let tmp = tempdir().unwrap();
        let offloader =
            ToolOutputOffloader::new(tmp.path().join("dialog"), tmp.path().join("tool_results"));
        let dec_cfg = DecisionCompactConfig {
            enabled: true,
            preserve_recent_messages: 1,
            preview_chars: 30,
            ..Default::default()
        };
        let bad_compactor =
            DecisionCompactor::new(dec_cfg).with_evaluator(Arc::new(BadSourceDecisionEvaluator));

        let mut msgs = vec![
            Message::user("Old request"),
            make_tool_call_msg("c1", "read_file", json!({})),
            make_tool_result_msg("c1", "read_file", &"B".repeat(500)),
            Message::user("Active request"),
        ];
        let outcome = bad_compactor
            .compact("s1", &mut msgs, None, Some(&offloader), 4.0)
            .await
            .unwrap();
        assert!(!outcome.changed);
        assert_eq!(outcome.tokens_after, outcome.tokens_before);

        // NativeContextManager preserves leading system prompt and drops orphaned tool results
        let mut lcc = LightContextConfig {
            strategy: "native".into(),
            ..Default::default()
        };
        lcc.context_compact_config.compact_threshold_ratio = 0.5;
        let native = NativeContextManager::with_config(Some(tmp.path().to_path_buf()), lcc.clone());
        let mut sys = Message::new();
        sys.role = Some(Role::System);
        sys.content = vec![ContentBlock::text("You are helpful.")];

        let big_convo = vec![
            sys.clone(),
            Message::user("First request"),
            make_tool_call_msg(
                "tc1",
                "execute_shell_command",
                json!({"command": "echo hi"}),
            ),
            make_tool_result_msg("tc1", "execute_shell_command", &"out\n".repeat(400)),
            Message::assistant("Middle reply"),
            Message::user("Final active question"),
        ];
        let built = native
            .build_context("s-nat", &big_convo, 400)
            .await
            .unwrap();
        assert_eq!(built[0].role, Some(Role::System));
        assert!(built
            .iter()
            .any(|m| m.text_content().contains("Final active question")));

        // Re-truncating an already-marked tool result shrinks it cleanly
        let pruner = ToolResultPruner::from_workspace(
            tmp.path(),
            ToolResultPruningConfig {
                enabled: true,
                pruning_recent_n: 1,
                pruning_old_msg_max_bytes: 80,
                pruning_recent_msg_max_bytes: 200,
                ..ToolResultPruningConfig::default()
            },
        );
        let (first_trunc, _) = pruner.prune_text(&"line\n".repeat(100), 200);
        assert!(first_trunc.contains(TRUNCATION_NOTICE_MARKER));
        let (second_trunc, _) = pruner.prune_text(&first_trunc, 80);
        assert!(second_trunc.contains(TRUNCATION_NOTICE_MARKER));
        assert!(second_trunc.len() < first_trunc.len());

        // ScrollContextManager with ContextSummarizer updates ContinuationSummary
        let scroll = ScrollContextManager::open_in_workspace(
            tmp.path(),
            "s-sum",
            Some("default".into()),
            lcc,
        )
        .unwrap()
        .with_summarizer(Arc::new(MockSummarizer));
        let mut s_msgs = vec![
            Message::user("Old billing question"),
            Message::assistant("Done billing.\n\n⟦ billing | done ⟧"),
            Message::user("Live turn question"),
        ];
        let res = scroll.compact("s-sum", &mut s_msgs, None).await.unwrap();
        assert!(res.compacted);
        let sum_md = scroll.describe_summary();
        assert!(sum_md.contains("Complete context persistence"));
    }
}
