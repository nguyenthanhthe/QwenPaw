//! Context-window resolution, `<think>`/`<tool_call>` tag parsing, and billing classification.
//!
//! Parity-aligned with gated unit crates:
//! - `rust/context-windows-rs/src/port.rs`
//! - `rust/tool-tag-parser-rs/src/port.rs` + full `parse_tool_calls_from_text`
//! - `rust/model-billing-rs/src/port.rs`

#![forbid(unsafe_code)]

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use uuid::Uuid;

// ===========================================================================
// 1. Context Window Resolver (`src/qwenpaw/providers/context_windows.py`)
// ===========================================================================

/// Fallback input-context window when nothing else resolves (128 Ki tokens).
pub const DEFAULT_CONTEXT_WINDOW: u32 = 128 * 1024;

const KNOWN_CONTEXT_WINDOWS: &[(&str, u32)] = &[
    // --- Qwen / DashScope ---
    ("qwen-long", 10_000_000),
    ("qwen-flash", 1_000_000),
    ("qwen-turbo-latest", 1_000_000),
    ("qwen-turbo", 131_072),
    ("qwen3.8", 1_000_000),
    ("qwen3.7-max", 1_000_000),
    ("qwen3.7-plus", 1_000_000),
    ("qwen3.6-plus", 1_000_000),
    ("qwen-plus-latest", 1_000_000),
    ("qwen-plus", 131_072),
    ("qwen3-coder-plus", 1_000_000),
    ("qwen3-coder", 262_144),
    ("qwen3-max", 262_144),
    ("qwen-max", 131_072),
    ("qwq", 131_072),
    // --- Anthropic ---
    ("claude-instant", 100_000),
    ("claude-2", 100_000),
    ("claude", 200_000),
    // --- OpenAI ---
    ("gpt-4.1", 1_047_576),
    ("gpt-5", 272_000),
    ("o4-mini", 200_000),
    ("o3", 200_000),
    // --- Google ---
    ("gemini-1.5-pro", 2_097_152),
    ("gemini", 1_048_576),
    // --- MiniMax ---
    ("minimax-m3", 1_000_000),
    ("minimax-m2.7", 204_800),
    // --- Others ---
    ("kimi-k3", 1_000_000),
    ("kimi-k2", 262_144),
    ("glm-5.2", 1_000_000),
    ("glm-4.6", 200_000),
    ("grok-4-fast", 2_000_000),
    ("grok-4", 256_000),
];

fn sorted_context_patterns() -> &'static [(&'static str, u32)] {
    static PATTERNS: OnceLock<Vec<(&'static str, u32)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let mut entries = KNOWN_CONTEXT_WINDOWS.to_vec();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        entries
    })
}

fn matches_at_boundary(model_id: &str, pattern: &str) -> bool {
    let mut offset = 0;
    while let Some(rel) = model_id[offset..].find(pattern) {
        let idx = offset + rel;
        let at_boundary = match model_id[..idx].chars().next_back() {
            None => true,
            Some(prev) => !prev.is_alphanumeric(),
        };
        if at_boundary {
            return true;
        }
        let Some(ch) = model_id[idx..].chars().next() else {
            break;
        };
        offset = idx + ch.len_utf8();
    }
    false
}

/// Resolve a model's documented context window size from its identifier.
pub fn known_context_size(model_id: &str) -> Option<u32> {
    let normalized = model_id.to_lowercase();
    if normalized.is_empty() {
        return None;
    }
    for &(pattern, tokens) in sorted_context_patterns() {
        if matches_at_boundary(&normalized, pattern) {
            return Some(tokens);
        }
    }
    None
}

/// Resolve effective context window respecting explicit override > auto-detected >
/// non-default configured > known catalog > [`DEFAULT_CONTEXT_WINDOW`].
pub fn resolve_context_window(
    model_id: &str,
    configured: Option<u32>,
    configured_is_explicit: bool,
    use_catalog: bool,
    auto_detected: Option<u32>,
) -> u32 {
    if configured_is_explicit {
        if let Some(c) = configured {
            return c;
        }
    }
    if let Some(a) = auto_detected {
        if a > 0 {
            return a;
        }
    }
    if let Some(c) = configured {
        if c > 0 && c != DEFAULT_CONTEXT_WINDOW {
            return c;
        }
    }
    if use_catalog {
        if let Some(known) = known_context_size(model_id) {
            return known;
        }
    }
    DEFAULT_CONTEXT_WINDOW
}

/// Stateless resolver facade matching Layer-1 contract (#13).
pub struct ContextWindowResolver;

impl ContextWindowResolver {
    pub fn known_context_size(model_id: &str) -> Option<u32> {
        known_context_size(model_id)
    }

    pub fn resolve_context_window(
        model_id: &str,
        configured: Option<u32>,
        configured_is_explicit: bool,
        use_catalog: bool,
        auto_detected: Option<u32>,
    ) -> u32 {
        resolve_context_window(
            model_id,
            configured,
            configured_is_explicit,
            use_catalog,
            auto_detected,
        )
    }
}

// ===========================================================================
// 2. Tool & Think Tag Parser (`src/qwenpaw/providers/tool_tag_parser.py`)
// ===========================================================================

pub const THINK_START: &str = "<think>";
pub const THINK_END: &str = "</think>";
pub const TOOL_CALL_START: &str = "<tool_call>";
pub const TOOL_CALL_END: &str = "</tool_call>";

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

fn py_trim_end(s: &str) -> &str {
    s.trim_end_matches(is_py_whitespace)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextWithThinking {
    pub thinking: String,
    pub remaining_text: String,
    pub has_open_tag: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
    pub raw_arguments: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TextWithToolCalls {
    pub text_before: String,
    pub text_after: String,
    pub tool_calls: Vec<ParsedToolCall>,
    pub has_open_tag: bool,
    pub partial_tool_text: String,
}

fn tool_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)<tool_call>\s*(.*?)\s*</tool_call>").expect("valid tool_call regex")
    })
}

fn xml_func_strict_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)<function=([^>]+)>(.*?)</function>").expect("valid xml func regex")
    })
}

fn xml_param_strict_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)<parameter=([^>]+)>(.*?)</parameter>").expect("valid xml param regex")
    })
}

fn generate_call_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    format!("call_{}", &hex[..12])
}

/// Extract `<parameter=name>value` pairs even when closing `</parameter>` tags are missing.
fn extract_params_lenient(body: &str) -> Map<String, Value> {
    let mut args = Map::new();
    let mut cursor = 0;
    while let Some(rel) = body[cursor..].find("<parameter=") {
        let tag_start = cursor + rel + "<parameter=".len();
        let Some(gt_rel) = body[tag_start..].find('>') else {
            break;
        };
        let param_name = py_trim(&body[tag_start..tag_start + gt_rel]);
        let val_start = tag_start + gt_rel + 1;
        let rest = &body[val_start..];
        let mut val_end_rel = rest.len();
        for stop in ["<parameter=", "</parameter>", "<function=", "</function>"] {
            if let Some(pos) = rest.find(stop) {
                val_end_rel = val_end_rel.min(pos);
            }
        }
        let val = py_trim(&rest[..val_end_rel]);
        if !param_name.is_empty() {
            args.insert(param_name.to_string(), Value::String(val.to_string()));
        }
        cursor = val_start + val_end_rel;
    }
    args
}

fn parse_xml_tool_call(raw_text: &str) -> Option<ParsedToolCall> {
    if let Some(caps) = xml_func_strict_re().captures(raw_text) {
        let name = py_trim(caps.get(1)?.as_str());
        if name.is_empty() {
            return None;
        }
        let body = caps.get(2)?.as_str();
        let mut args = Map::new();
        for p in xml_param_strict_re().captures_iter(body) {
            if let (Some(k), Some(v)) = (p.get(1), p.get(2)) {
                args.insert(
                    py_trim(k.as_str()).to_string(),
                    Value::String(py_trim(v.as_str()).to_string()),
                );
            }
        }
        let lenient = extract_params_lenient(body);
        if lenient.len() > args.len() {
            args = lenient;
        }
        if args.is_empty() && body.contains("<parameter=") {
            return None;
        }
        let value = Value::Object(args);
        let raw_arguments = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
        return Some(ParsedToolCall {
            id: generate_call_id(),
            name: name.to_string(),
            arguments: value,
            raw_arguments,
        });
    }

    // Lenient XML format (no closing </function>)
    let f_idx = raw_text.find("<function=")?;
    let name_start = f_idx + "<function=".len();
    let gt_rel = raw_text[name_start..].find('>')?;
    let name = py_trim(&raw_text[name_start..name_start + gt_rel]);
    if name.is_empty() {
        return None;
    }
    let body_start = name_start + gt_rel + 1;
    let rest = &raw_text[body_start..];
    let body_end = rest
        .find("<function=")
        .into_iter()
        .chain(rest.find("</function>"))
        .min()
        .unwrap_or(rest.len());
    let args = extract_params_lenient(&rest[..body_end]);
    if args.is_empty() {
        return None;
    }
    let value = Value::Object(args);
    let raw_arguments = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    Some(ParsedToolCall {
        id: generate_call_id(),
        name: name.to_string(),
        arguments: value,
        raw_arguments,
    })
}

fn parse_single_tool_call(raw_text: &str) -> Option<ParsedToolCall> {
    let stripped = py_trim(raw_text);
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(stripped) {
        let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
        if name.is_empty() {
            return None;
        }
        let arguments = match obj.get("arguments") {
            Some(Value::String(s)) => {
                serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::Object(Map::new()))
            }
            Some(other) => other.clone(),
            None => Value::Object(Map::new()),
        };
        let raw_arguments = serde_json::to_string(&arguments).unwrap_or_else(|_| "{}".to_string());
        return Some(ParsedToolCall {
            id: generate_call_id(),
            name: name.to_string(),
            arguments,
            raw_arguments,
        });
    }
    parse_xml_tool_call(stripped)
}

/// Fast substring check for `<think>`.
pub fn text_contains_think_tag(text: &str) -> bool {
    text.contains(THINK_START)
}

/// Extract `<think>...</think>` content from `text` (matching `tool-tag-parser-rs`).
pub fn extract_thinking_from_text(text: &str) -> TextWithThinking {
    if let Some(start) = text.find(THINK_START) {
        let after_start = start + THINK_START.len();
        if let Some(end_rel) = text[after_start..].find(THINK_END) {
            let thinking = py_trim(&text[after_start..after_start + end_rel]).to_string();
            let after_end = after_start + end_rel + THINK_END.len();
            let mut combined = String::with_capacity(start + (text.len() - after_end));
            combined.push_str(&text[..start]);
            combined.push_str(&text[after_end..]);
            return TextWithThinking {
                thinking,
                remaining_text: py_trim(&combined).to_string(),
                has_open_tag: false,
            };
        }
        return TextWithThinking {
            thinking: py_trim(&text[after_start..]).to_string(),
            remaining_text: py_trim(&text[..start]).to_string(),
            has_open_tag: true,
        };
    }
    TextWithThinking {
        thinking: String::new(),
        remaining_text: text.to_string(),
        has_open_tag: false,
    }
}

/// Fast substring check for `<tool_call>`.
pub fn text_contains_tool_call_tag(text: &str) -> bool {
    text.contains(TOOL_CALL_START)
}

/// Extract all `<tool_call>...</tool_call>` blocks (JSON, strict XML, or lenient XML).
pub fn parse_tool_calls_from_text(text: &str) -> TextWithToolCalls {
    let matches: Vec<_> = tool_call_re().captures_iter(text).collect();
    if matches.is_empty() {
        if let Some(open_idx) = text.rfind(TOOL_CALL_START) {
            return TextWithToolCalls {
                text_before: py_trim_end(&text[..open_idx]).to_string(),
                text_after: String::new(),
                tool_calls: Vec::new(),
                has_open_tag: true,
                partial_tool_text: text[open_idx + TOOL_CALL_START.len()..].to_string(),
            };
        }
        return TextWithToolCalls {
            text_before: text.to_string(),
            ..TextWithToolCalls::default()
        };
    }

    let first_start = matches[0].get(0).map_or(0, |m| m.start());
    let last_end = matches
        .last()
        .and_then(|c| c.get(0))
        .map_or(text.len(), |m| m.end());

    let text_before = py_trim_end(&text[..first_start]).to_string();
    let remaining = &text[last_end..];
    let (text_after, has_open_tag, partial_tool_text) =
        if let Some(open_idx) = remaining.find(TOOL_CALL_START) {
            (
                py_trim(&remaining[..open_idx]).to_string(),
                true,
                remaining[open_idx + TOOL_CALL_START.len()..].to_string(),
            )
        } else {
            (py_trim(remaining).to_string(), false, String::new())
        };

    let mut tool_calls = Vec::new();
    for caps in matches {
        if let Some(inner) = caps.get(1) {
            if let Some(parsed) = parse_single_tool_call(inner.as_str()) {
                tool_calls.push(parsed);
            }
        }
    }

    TextWithToolCalls {
        text_before,
        text_after,
        tool_calls,
        has_open_tag,
        partial_tool_text,
    }
}

/// Facade struct matching Layer-1 contract (#13).
pub struct ToolTagParser;

impl ToolTagParser {
    pub fn contains_think_tag(text: &str) -> bool {
        text_contains_think_tag(text)
    }

    pub fn extract_thinking(text: &str) -> TextWithThinking {
        extract_thinking_from_text(text)
    }

    pub fn contains_tool_call_tag(text: &str) -> bool {
        text_contains_tool_call_tag(text)
    }

    pub fn parse_tool_calls(text: &str) -> TextWithToolCalls {
        parse_tool_calls_from_text(text)
    }
}

// ===========================================================================
// 3. Model Billing (`src/qwenpaw/providers/model_billing.py` / `model-billing-rs`)
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingLabel {
    Free,
    Paid,
    #[default]
    Unknown,
}

impl BillingLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Paid => "paid",
            Self::Unknown => "unknown",
        }
    }
}

fn dec_str_sign(raw: &str) -> Option<i8> {
    let cleaned = raw.trim().replace('_', "");
    let neg = cleaned.starts_with('-');
    let rest = cleaned.strip_prefix(['+', '-']).unwrap_or(&cleaned);
    let (mant, exp) = rest
        .find(['e', 'E'])
        .map_or((rest, None), |i| (&rest[..i], Some(&rest[i + 1..])));
    let digs = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let (ip, fp) = mant.split_once('.').unwrap_or((mant, ""));
    if (ip.is_empty() && fp.is_empty())
        || (!ip.is_empty() && !digs(ip))
        || (!fp.is_empty() && !digs(fp))
    {
        return None;
    }
    if let Some(e) = exp {
        let d = e.strip_prefix(['+', '-']).unwrap_or(e);
        if !digs(d) || d.parse::<i128>().ok()? > 999_999_999_999_999_999 {
            return None;
        }
    }
    Some(if !mant.bytes().any(|b| matches!(b, b'1'..=b'9')) {
        0
    } else if neg {
        -1
    } else {
        1
    })
}

fn dec_value_sign(v: &Value) -> Option<i8> {
    match v {
        Value::Number(n) => {
            let x = n.as_f64()?;
            x.is_finite().then_some(if x > 0.0 {
                1
            } else if x < 0.0 {
                -1
            } else {
                0
            })
        }
        Value::String(s) => dec_str_sign(s),
        Value::Bool(b) => Some(i8::from(*b)),
        _ => None,
    }
}

/// Normalize a JSON pricing object into string values, dropping `null` entries.
pub fn normalize_pricing(value: &Value) -> BTreeMap<String, String> {
    let Some(map) = value.as_object() else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        if v.is_null() {
            continue;
        }
        let s = match v {
            Value::String(s) => s.clone(),
            Value::Bool(true) => "True".to_string(),
            Value::Bool(false) => "False".to_string(),
            other => other.to_string(),
        };
        out.insert(k.clone(), s);
    }
    out
}

/// Classify a model's billing status (`free`, `paid`, or `unknown`) from pricing
/// map values and optional `is_free` flag (parity with `model-billing-rs`).
pub fn classify_pricing(
    pricing: &BTreeMap<String, Value>,
    free_flag: Option<bool>,
) -> BillingLabel {
    let (mut pos, mut invalid) = (false, false);
    for (k, v) in pricing {
        if k == "discount" {
            continue;
        }
        match dec_value_sign(v) {
            Some(1) => pos = true,
            Some(0) => {}
            _ => invalid = true,
        }
    }
    if pos || free_flag == Some(false) {
        BillingLabel::Paid
    } else if free_flag == Some(true)
        || (!invalid && pricing.contains_key("prompt") && pricing.contains_key("completion"))
    {
        BillingLabel::Free
    } else {
        BillingLabel::Unknown
    }
}

/// Convenience variant of [`classify_pricing`] for `BTreeMap<String, String>` pricing maps.
pub fn classify_pricing_strings(
    pricing: &BTreeMap<String, String>,
    free_flag: Option<bool>,
) -> BillingLabel {
    let map: BTreeMap<String, Value> = pricing
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    classify_pricing(&map, free_flag)
}
