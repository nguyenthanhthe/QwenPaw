//! Core channel traits, routing targets, health/QR/webhook DTOs, and
//! markdown-to-channel [`ChannelRenderer`].
//!
//! Mirrors `src/qwenpaw/app/channels/base.py` and `renderer.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use qwenpaw_types::channel::ChannelAddress;
use qwenpaw_types::schemas::{
    AgentRequest, AudioContent, ContentBlock, ContentType, Event, FileContent, ImageContent,
    Message, MessageType, RefusalContent, RunStatus, TextContent, VideoContent,
};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::normalize_cjk_emphasis;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

// ---------------------------------------------------------------------------
// Routing, Status, Health, Descriptor, Webhook & QR DTOs
// ---------------------------------------------------------------------------

/// Delivery target identifying the destination conversation/user on a channel.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChannelTarget {
    pub channel: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<ChannelAddress>,
    #[serde(default)]
    pub meta: BTreeMap<String, Value>,
}

impl ChannelTarget {
    pub fn new(
        channel: impl Into<String>,
        user_id: impl Into<String>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            channel: channel.into(),
            user_id: user_id.into(),
            session_id: session_id.into(),
            address: None,
            meta: BTreeMap::new(),
        }
    }

    pub fn with_address(mut self, address: ChannelAddress) -> Self {
        self.address = Some(address);
        self
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// Return the canonical routing handle (`address.to_handle()`, `user_id`, or `session_id`).
    pub fn to_handle(&self) -> String {
        if let Some(ref addr) = self.address {
            return addr.to_handle();
        }
        if !self.user_id.is_empty() {
            return self.user_id.clone();
        }
        self.session_id.clone()
    }
}

/// Lifecycle state of a channel adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStatus {
    #[default]
    Stopped,
    Starting,
    Running,
    Degraded,
    Error,
}

impl ChannelStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Degraded => "degraded",
            Self::Error => "error",
        }
    }
}

/// Live health snapshot returned by [`Channel::health`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelHealth {
    pub channel_key: String,
    pub status: ChannelStatus,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub metrics: BTreeMap<String, Value>,
}

impl ChannelHealth {
    pub fn stopped(channel_key: impl Into<String>) -> Self {
        Self {
            channel_key: channel_key.into(),
            status: ChannelStatus::Stopped,
            connected: false,
            last_activity_at: None,
            last_error: None,
            metrics: BTreeMap::new(),
        }
    }

    pub fn running(channel_key: impl Into<String>) -> Self {
        Self {
            channel_key: channel_key.into(),
            status: ChannelStatus::Running,
            connected: true,
            last_activity_at: Some(Utc::now()),
            last_error: None,
            metrics: BTreeMap::new(),
        }
    }

    pub fn degraded(channel_key: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            channel_key: channel_key.into(),
            status: ChannelStatus::Degraded,
            connected: false,
            last_activity_at: Some(Utc::now()),
            last_error: Some(err.into()),
            metrics: BTreeMap::new(),
        }
    }

    pub fn error(channel_key: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            channel_key: channel_key.into(),
            status: ChannelStatus::Error,
            connected: false,
            last_activity_at: Some(Utc::now()),
            last_error: Some(err.into()),
            metrics: BTreeMap::new(),
        }
    }
}

/// Static capability & catalog metadata for a channel implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDescriptor {
    pub key: String,
    pub label: String,
    pub description: String,
    pub is_builtin: bool,
    pub tier: u8,
    pub supports_webhook: bool,
    pub supports_websocket: bool,
    pub supports_qrcode: bool,
    pub supports_streaming: bool,
    #[serde(default)]
    pub identity_fields: Vec<String>,
}

/// Inbound HTTP webhook request dispatched into a channel adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRequest {
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

fn default_post() -> String {
    "POST".to_string()
}

impl WebhookRequest {
    pub fn post_json(path: impl Into<String>, payload: &Value) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Self {
            method: "POST".to_string(),
            path: path.into(),
            headers,
            query: BTreeMap::new(),
            body: serde_json::to_vec(payload).unwrap_or_default(),
        }
    }

    /// Lookup a header case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
    }

    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json_body(&self) -> Result<Value> {
        serde_json::from_slice(&self.body).map_err(QwenPawError::from)
    }
}

/// HTTP response returned by [`Channel::handle_webhook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookResponse {
    pub status: u16,
    pub content_type: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

impl WebhookResponse {
    pub fn ok_json(payload: &Value) -> Self {
        Self {
            status: 200,
            content_type: "application/json".to_string(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "text/plain; charset=utf-8".to_string(),
            headers: BTreeMap::new(),
            body: text.into().into_bytes(),
        }
    }

    pub fn ok_xml(xml: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "application/xml; charset=utf-8".to_string(),
            headers: BTreeMap::new(),
            body: xml.into().into_bytes(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            content_type: "application/json".to_string(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({ "error": msg.into() })).unwrap_or_default(),
        }
    }

    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: 401,
            content_type: "application/json".to_string(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({ "error": msg.into() })).unwrap_or_default(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: 404,
            content_type: "application/json".to_string(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&json!({ "error": msg.into() })).unwrap_or_default(),
        }
    }

    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json_body(&self) -> Result<Value> {
        serde_json::from_slice(&self.body).map_err(QwenPawError::from)
    }
}

/// QR-code login lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrLoginState {
    #[default]
    Idle,
    Fetching,
    Pending,
    Scanned,
    Confirmed,
    Expired,
    Error,
}

/// QR login status payload returned by [`Channel::qr_status`] and QR session APIs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QrStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub state: QrLoginState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_svg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_ascii: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, Value>,
}

impl QrStatus {
    pub fn idle() -> Self {
        Self {
            state: QrLoginState::Idle,
            ..Self::default()
        }
    }
}

// ---------------------------------------------------------------------------
// ProcessHandler & Channel traits
// ---------------------------------------------------------------------------

/// Decoupled agent-execution callback mirroring Python `app/channels/base.py::ProcessHandler`.
///
/// Accepts a normalized [`AgentRequest`] and returns the emitted [`Event`] sequence
/// (typically ending in completed assistant message events).
#[async_trait]
pub trait ProcessHandler: Send + Sync {
    async fn process(&self, request: AgentRequest) -> Result<Vec<Event>>;
}

/// Simple echo [`ProcessHandler`] useful for tests and loopback smoke checks.
#[derive(Debug, Default, Clone)]
pub struct EchoProcessHandler {
    pub prefix: String,
}

impl EchoProcessHandler {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }
}

#[async_trait]
impl ProcessHandler for EchoProcessHandler {
    async fn process(&self, request: AgentRequest) -> Result<Vec<Event>> {
        let user_text = request
            .input
            .iter()
            .map(Message::text_content)
            .collect::<Vec<_>>()
            .join("\n");
        let reply_text = if self.prefix.is_empty() {
            user_text
        } else {
            format!("{}{}", self.prefix, user_text)
        };
        let mut msg = Message::assistant(reply_text);
        msg.completed();
        let mut extra = BTreeMap::new();
        extra.insert(
            "message".to_string(),
            serde_json::to_value(&msg).unwrap_or(Value::Null),
        );
        Ok(vec![Event {
            object: Some("message".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra,
        }])
    }
}

/// Closure-backed [`ProcessHandler`] adapter.
pub struct FnProcessHandler<F>
where
    F: Fn(AgentRequest) -> Pin<Box<dyn Future<Output = Result<Vec<Event>>> + Send>> + Send + Sync,
{
    func: F,
}

impl<F> FnProcessHandler<F>
where
    F: Fn(AgentRequest) -> Pin<Box<dyn Future<Output = Result<Vec<Event>>> + Send>> + Send + Sync,
{
    pub fn new(func: F) -> Self {
        Self { func }
    }
}

#[async_trait]
impl<F> ProcessHandler for FnProcessHandler<F>
where
    F: Fn(AgentRequest) -> Pin<Box<dyn Future<Output = Result<Vec<Event>>> + Send>> + Send + Sync,
{
    async fn process(&self, request: AgentRequest) -> Result<Vec<Event>> {
        (self.func)(request).await
    }
}

/// Core trait implemented by every QwenPaw channel adapter (built-in Console + 18 external channels).
#[async_trait]
pub trait Channel: Send + Sync {
    /// Canonical channel key (e.g. `"console"`, `"telegram"`, `"dingtalk"`).
    fn key(&self) -> &str;

    /// Static descriptor exposing capabilities and catalog metadata.
    fn descriptor(&self) -> ChannelDescriptor;

    /// Start background loops (WS / long-poll / MQTT / SIP) or mark active.
    async fn start(&self) -> Result<()>;

    /// Gracefully stop background tasks and release connections.
    async fn stop(&self) -> Result<()>;

    /// Return current live health and diagnostic metrics.
    async fn health(&self) -> ChannelHealth;

    /// Send rendered outgoing content blocks to `to`.
    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()>;

    /// Render a completed [`Message`] and deliver it via [`Channel::send`].
    async fn on_event_content(&self, target: &ChannelTarget, msg: &Message) -> Result<()> {
        let renderer = ChannelRenderer::default();
        let parts = renderer.message_to_parts(msg);
        if parts.is_empty() {
            return Ok(());
        }
        let meta = serde_json::to_value(&target.meta).unwrap_or(Value::Null);
        self.send(target, &parts, &meta).await
    }

    /// Handle an inbound HTTP webhook POST/GET request routed to this channel.
    async fn handle_webhook(&self, _req: &WebhookRequest) -> Result<WebhookResponse> {
        Ok(WebhookResponse::not_found(format!(
            "Channel '{}' does not expose a webhook endpoint",
            self.key()
        )))
    }

    /// Return current QR-code authentication status (if supported).
    async fn qr_status(&self) -> Result<QrStatus> {
        Ok(QrStatus::idle())
    }

    /// Deliver an approval notification card/message to `target`.
    async fn send_approval_notification(
        &self,
        target: &ChannelTarget,
        request_id: &str,
        tool_name: &str,
        severity: &str,
        summary: &str,
    ) -> Result<()> {
        let body = format!(
            "🛡️ **Approval Required** (`{}`)\n• Tool: `{tool_name}`\n• Severity: `{severity}`\n\n{summary}",
            request_id.chars().take(8).collect::<String>()
        );
        let blocks = vec![ContentBlock::text(body)];
        let meta = json!({
            "approval_request_id": request_id,
            "tool_name": tool_name,
            "severity": severity,
        });
        self.send(target, &blocks, &meta).await
    }
}

// ---------------------------------------------------------------------------
// ChannelRenderer (Message -> outgoing ContentBlocks + formatting helpers)
// ---------------------------------------------------------------------------

/// Display configuration shared across channel rendering and streaming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDisplayConfig {
    #[serde(default = "default_true")]
    pub show_tool_details: bool,
    #[serde(default = "default_true")]
    pub show_thinking: bool,
    #[serde(default = "default_true")]
    pub show_tool_calls: bool,
    #[serde(default = "default_true")]
    pub show_tool_results: bool,
    /// `0` means unlimited (no truncation).
    #[serde(default = "default_tool_call_max_len")]
    pub tool_call_max_length: usize,
    /// `0` means unlimited (no truncation).
    #[serde(default = "default_tool_result_max_len")]
    pub tool_result_max_length: usize,
}

fn default_true() -> bool {
    true
}
fn default_tool_call_max_len() -> usize {
    200
}
fn default_tool_result_max_len() -> usize {
    500
}

impl Default for ChannelDisplayConfig {
    fn default() -> Self {
        Self {
            show_tool_details: true,
            show_thinking: true,
            show_tool_calls: true,
            show_tool_results: true,
            tool_call_max_length: 200,
            tool_result_max_length: 500,
        }
    }
}

/// Channel formatting capabilities controlling markdown, code fences, and emoji.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderStyle {
    pub display_config: ChannelDisplayConfig,
    pub supports_markdown: bool,
    pub supports_code_fence: bool,
    pub use_emoji: bool,
    pub internal_tools: HashSet<String>,
}

impl Default for RenderStyle {
    fn default() -> Self {
        Self {
            display_config: ChannelDisplayConfig::default(),
            supports_markdown: true,
            supports_code_fence: true,
            use_emoji: true,
            internal_tools: HashSet::new(),
        }
    }
}

/// Rendered content block paired with its semantic provenance role.
#[derive(Debug, Clone, PartialEq)]
pub struct SemanticContentPart {
    pub part: ContentBlock,
    pub role: String,
    pub mime_type: String,
}

/// Strip leading scroll-context headline marker `⟦ ... ⟧` from display text.
pub fn strip_headline(text: &str) -> String {
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix('\u{27e6}') {
        if let Some(end) = rest.find('\u{27e7}') {
            return rest[end + '\u{27e7}'.len_utf8()..]
                .trim_start_matches([' ', '\n', '\r'])
                .to_string();
        }
    }
    text.to_string()
}

fn truncate_tool_text(value: &str, limit: usize) -> String {
    if limit == 0 {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= limit {
        return value.to_string();
    }
    let prefix: String = chars[..limit].iter().collect();
    format!("{prefix}...")
}

fn fmt_tool_call(name: &str, args_preview: &str, style: &RenderStyle) -> String {
    if style.supports_markdown && style.use_emoji {
        format!("🔧 **{name}**\n```\n{args_preview}\n```")
    } else if style.supports_markdown {
        format!("**{name}**\n```\n{args_preview}\n```")
    } else if style.supports_code_fence {
        format!("{name}\n```\n{args_preview}\n```")
    } else {
        format!("{name}: {args_preview}")
    }
}

fn fmt_tool_output_label(name: &str, style: &RenderStyle) -> String {
    if style.use_emoji {
        format!("✅ **{name}**:")
    } else if style.supports_markdown {
        format!("**{name}**:")
    } else {
        format!("{name}:")
    }
}

fn fmt_code_block(preview: &str, style: &RenderStyle) -> String {
    if style.supports_code_fence {
        format!("\n```\n{preview}\n```")
    } else {
        format!("\n{preview}")
    }
}

/// Converts runtime [`Message`] and [`ContentBlock`] values into channel-ready
/// parts and formatted markdown/plain-text payloads.
#[derive(Debug, Clone, Default)]
pub struct ChannelRenderer {
    pub style: RenderStyle,
}

/// Upstream-compatible alias for [`ChannelRenderer`].
pub type MessageRenderer = ChannelRenderer;

impl ChannelRenderer {
    pub fn new(style: RenderStyle) -> Self {
        Self { style }
    }

    pub fn plain_text() -> Self {
        Self {
            style: RenderStyle {
                supports_markdown: false,
                supports_code_fence: false,
                use_emoji: false,
                ..RenderStyle::default()
            },
        }
    }

    /// Convert a [`Message`] into sendable [`ContentBlock`] parts.
    pub fn message_to_parts(&self, message: &Message) -> Vec<ContentBlock> {
        self.render_internal(message, false)
            .into_iter()
            .map(|s| s.part)
            .collect()
    }

    /// Convert a [`Message`] into [`SemanticContentPart`] entries preserving roles.
    pub fn message_to_semantic_parts(&self, message: &Message) -> Vec<SemanticContentPart> {
        self.render_internal(message, true)
    }

    fn render_internal(&self, message: &Message, semantic: bool) -> Vec<SemanticContentPart> {
        let s = &self.style;
        if !s.display_config.show_thinking && message.r#type == MessageType::Reasoning {
            return Vec::new();
        }
        if semantic && message.r#type == MessageType::Reasoning {
            let mut out = Vec::new();
            for block in &message.content {
                if let Some(t) = block.as_text() {
                    let clean = strip_headline(t);
                    if !clean.is_empty() {
                        out.push(SemanticContentPart {
                            part: ContentBlock::text(clean),
                            role: "reasoning".to_string(),
                            mime_type: String::new(),
                        });
                    }
                }
            }
            return out;
        }

        if matches!(
            message.r#type,
            MessageType::FunctionCall | MessageType::PluginCall | MessageType::McpToolCall
        ) {
            let mut parts = self.parts_for_tool_call(&message.content);
            if parts.is_empty() && s.display_config.show_tool_calls {
                parts.push(ContentBlock::text(format!("[{:?}]", message.r#type)));
            }
            return parts
                .into_iter()
                .map(|part| SemanticContentPart {
                    part,
                    role: "rendered".to_string(),
                    mime_type: String::new(),
                })
                .collect();
        }

        if matches!(
            message.r#type,
            MessageType::FunctionCallOutput
                | MessageType::PluginCallOutput
                | MessageType::McpToolCallOutput
        ) {
            let mut parts = self.parts_for_tool_output(&message.content);
            if parts.is_empty() && s.display_config.show_tool_results {
                parts.push(ContentBlock::text(format!("[{:?}]", message.r#type)));
            }
            return parts
                .into_iter()
                .map(|part| SemanticContentPart {
                    part,
                    role: "rendered".to_string(),
                    mime_type: String::new(),
                })
                .collect();
        }

        let mut result = Vec::new();
        for block in &message.content {
            match block {
                ContentBlock::Text(tc) if !tc.text.is_empty() => {
                    let mut text = strip_headline(&tc.text);
                    if !text.is_empty() {
                        if s.supports_markdown {
                            text = normalize_cjk_emphasis(&text);
                        }
                        result.push(SemanticContentPart {
                            part: ContentBlock::Text(TextContent::new(text)),
                            role: "message".to_string(),
                            mime_type: String::new(),
                        });
                    }
                }
                ContentBlock::Refusal(rc) if !rc.refusal.is_empty() => {
                    result.push(SemanticContentPart {
                        part: ContentBlock::Refusal(RefusalContent::new(rc.refusal.clone())),
                        role: "refusal".to_string(),
                        mime_type: String::new(),
                    });
                }
                ContentBlock::Image(ic) if ic.image_url.is_some() => {
                    result.push(SemanticContentPart {
                        part: ContentBlock::Image(ImageContent::new(
                            ic.image_url.clone().unwrap_or_default(),
                        )),
                        role: "media".to_string(),
                        mime_type: "image/*".to_string(),
                    });
                }
                ContentBlock::Video(vc) if vc.video_url.is_some() => {
                    result.push(SemanticContentPart {
                        part: ContentBlock::Video(VideoContent::new(
                            vc.video_url.clone().unwrap_or_default(),
                        )),
                        role: "media".to_string(),
                        mime_type: "video/*".to_string(),
                    });
                }
                ContentBlock::Audio(ac) if ac.data.is_some() => {
                    result.push(SemanticContentPart {
                        part: ContentBlock::Audio(AudioContent::new(
                            ac.data.clone(),
                            ac.format.clone(),
                        )),
                        role: "media".to_string(),
                        mime_type: "audio/*".to_string(),
                    });
                }
                ContentBlock::File(fc) if fc.file_url.is_some() => {
                    result.push(SemanticContentPart {
                        part: ContentBlock::File(FileContent::new(
                            fc.filename.clone(),
                            fc.file_url.clone(),
                        )),
                        role: "media".to_string(),
                        mime_type: "application/octet-stream".to_string(),
                    });
                }
                _ => {}
            }
        }
        result
    }

    fn parts_for_tool_call(&self, content: &[ContentBlock]) -> Vec<ContentBlock> {
        let s = &self.style;
        if !s.display_config.show_tool_calls {
            return Vec::new();
        }
        let mut out = Vec::new();
        for block in content {
            let ContentBlock::Data(dc) = block else {
                continue;
            };
            let Some(obj) = dc.data.as_object() else {
                continue;
            };
            let name = obj.get("name").and_then(Value::as_str).unwrap_or("tool");
            let args = match obj.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(v) => v.to_string(),
                None => "{}".to_string(),
            };
            let preview = if !s.display_config.show_tool_details {
                "...".to_string()
            } else {
                truncate_tool_text(&args, s.display_config.tool_call_max_length)
            };
            out.push(ContentBlock::text(fmt_tool_call(name, &preview, s)));
        }
        out
    }

    fn parts_for_tool_output(&self, content: &[ContentBlock]) -> Vec<ContentBlock> {
        let s = &self.style;
        let mut out = Vec::new();
        for block in content {
            let ContentBlock::Data(dc) = block else {
                continue;
            };
            let Some(obj) = dc.data.as_object() else {
                continue;
            };
            let name = obj.get("name").and_then(Value::as_str).unwrap_or("tool");
            let raw_output = obj.get("output").cloned().unwrap_or(Value::Null);
            let parsed = match &raw_output {
                Value::String(text) => {
                    serde_json::from_str::<Value>(text).unwrap_or_else(|_| raw_output.clone())
                }
                _ => raw_output,
            };

            if let Value::Array(items) = parsed {
                let mut text_lines = Vec::new();
                for item in items {
                    if let Ok(cb) = serde_json::from_value::<ContentBlock>(item) {
                        match &cb {
                            ContentBlock::Image(_)
                            | ContentBlock::Audio(_)
                            | ContentBlock::Video(_)
                            | ContentBlock::File(_) => {
                                if s.display_config.show_tool_results
                                    || !s.internal_tools.contains(name)
                                {
                                    out.push(cb);
                                }
                            }
                            ContentBlock::Text(tc) if !tc.text.is_empty() => {
                                text_lines.push(tc.text.clone());
                            }
                            _ => {}
                        }
                    }
                }
                if s.display_config.show_tool_results {
                    if !s.display_config.show_tool_details {
                        out.push(ContentBlock::text(format!(
                            "{}{}",
                            fmt_tool_output_label(name, s),
                            fmt_code_block("...", s)
                        )));
                    } else {
                        out.push(ContentBlock::text(fmt_tool_output_label(name, s)));
                        if !text_lines.is_empty() {
                            let joined = text_lines.join("\n");
                            out.push(ContentBlock::text(truncate_tool_text(
                                &joined,
                                s.display_config.tool_result_max_length,
                            )));
                        }
                    }
                }
                continue;
            }

            if s.display_config.show_tool_results {
                let raw_str = match parsed {
                    Value::Null => String::new(),
                    Value::String(st) => st,
                    other => other.to_string(),
                };
                let preview = if !s.display_config.show_tool_details {
                    "...".to_string()
                } else {
                    truncate_tool_text(&raw_str, s.display_config.tool_result_max_length)
                };
                out.push(ContentBlock::text(format!(
                    "{}{}",
                    fmt_tool_output_label(name, s),
                    fmt_code_block(&preview, s)
                )));
            }
        }
        out
    }

    /// Render a slice of [`ContentBlock`]s into a markdown string (applying CJK emphasis fix).
    pub fn render_markdown(&self, blocks: &[ContentBlock]) -> String {
        let raw = extract_text_from_blocks(blocks);
        if self.style.supports_markdown {
            normalize_cjk_emphasis(&raw)
        } else {
            strip_basic_markdown(&raw)
        }
    }

    /// Render a slice of [`ContentBlock`]s into plain text with markdown markers stripped.
    pub fn render_plain_text(&self, blocks: &[ContentBlock]) -> String {
        strip_basic_markdown(&extract_text_from_blocks(blocks))
    }
}

/// Extract concatenated text, refusal text, and inline media links from [`ContentBlock`]s.
pub fn extract_text_from_blocks(blocks: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Text(t) if !t.text.is_empty() => parts.push(t.text.clone()),
            ContentBlock::Refusal(r) if !r.refusal.is_empty() => parts.push(r.refusal.clone()),
            ContentBlock::Image(i) => {
                if let Some(ref url) = i.image_url {
                    parts.push(format!("[image: {url}]"));
                }
            }
            ContentBlock::File(f) => {
                if let Some(ref url) = f.file_url {
                    let name = f.filename.as_deref().unwrap_or("file");
                    parts.push(format!("[file: {name} ({url})]"));
                }
            }
            ContentBlock::Video(v) => {
                if let Some(ref url) = v.video_url {
                    parts.push(format!("[video: {url}]"));
                }
            }
            ContentBlock::Audio(a) => {
                if let Some(ref data) = a.data {
                    parts.push(format!("[audio: {data}]"));
                }
            }
            _ => {}
        }
    }
    parts.join("\n")
}

/// Extract typed media references `(ContentType, url_or_data, optional_filename)` from blocks.
pub fn extract_media_from_blocks(
    blocks: &[ContentBlock],
) -> Vec<(ContentType, String, Option<String>)> {
    let mut media = Vec::new();
    for block in blocks {
        match block {
            ContentBlock::Image(i) => {
                if let Some(ref url) = i.image_url {
                    media.push((ContentType::Image, url.clone(), None));
                }
            }
            ContentBlock::File(f) => {
                if let Some(ref url) = f.file_url {
                    media.push((ContentType::File, url.clone(), f.filename.clone()));
                }
            }
            ContentBlock::Video(v) => {
                if let Some(ref url) = v.video_url {
                    media.push((ContentType::Video, url.clone(), None));
                }
            }
            ContentBlock::Audio(a) => {
                if let Some(ref data) = a.data {
                    media.push((ContentType::Audio, data.clone(), a.format.clone()));
                }
            }
            _ => {}
        }
    }
    media
}

/// Strip common markdown formatting (`**`, `__`, `` ` ``, headings) for plain-text channels.
pub fn strip_basic_markdown(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim_start_matches('#').trim_start();
        let cleaned = trimmed
            .replace("**", "")
            .replace("__", "")
            .replace("```", "");
        lines.push(cleaned);
    }
    lines.join("\n")
}

/// Split long text into chunks bounded by `max_chars`, preferring paragraph or line boundaries.
pub fn split_message_chunks(text: &str, max_chars: usize) -> Vec<String> {
    if max_chars == 0 || text.chars().count() <= max_chars {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut remaining = text;
    while !remaining.is_empty() {
        if remaining.chars().count() <= max_chars {
            chunks.push(remaining.to_string());
            break;
        }
        let split_byte = remaining
            .char_indices()
            .nth(max_chars)
            .map(|(idx, _)| idx)
            .unwrap_or(remaining.len());
        let window = &remaining[..split_byte];
        let cut = window
            .rfind("\n\n")
            .or_else(|| window.rfind('\n'))
            .or_else(|| window.rfind(' '))
            .filter(|&pos| pos > split_byte / 3)
            .unwrap_or(split_byte);
        chunks.push(remaining[..cut].trim_end().to_string());
        remaining = remaining[cut..].trim_start_matches(['\n', ' ']);
    }
    chunks
}

// ---------------------------------------------------------------------------
// Shared HTTP client & cryptographic webhook verification helpers
// ---------------------------------------------------------------------------

/// Build a configured `reqwest::Client` with reasonable channel timeouts.
pub fn build_http_client(timeout_secs: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(5)))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Compute lowercase hex `HMAC-SHA256(secret, data)`.
pub fn hmac_sha256_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Compute standard Base64 `HMAC-SHA256(secret, data)`.
pub fn hmac_sha256_base64(secret: &[u8], data: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(data);
    B64_STD.encode(mac.finalize().into_bytes())
}

/// Compute lowercase hex `HMAC-SHA1(secret, data)`.
pub fn hmac_sha1_hex(secret: &[u8], data: &[u8]) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Compute standard Base64 `HMAC-SHA1(secret, data)`.
pub fn hmac_sha1_base64(secret: &[u8], data: &[u8]) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(data);
    B64_STD.encode(mac.finalize().into_bytes())
}

/// Constant-time string equality check delegated to `qwenpaw-security`.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    qwenpaw_security::auth::constant_time_eq_str(a, b)
}

/// Format a rich markdown approval body from a [`qwenpaw_security::ToolGuardResult`].
pub fn format_approval_body_from_guard(
    result: &qwenpaw_security::ToolGuardResult,
    max_items: usize,
) -> String {
    qwenpaw_security::tool_guard::format_channel_approval_body(result, max_items)
}

/// Helper to build an [`AgentRequest`] from an inbound channel message.
pub fn build_agent_request(
    channel: &str,
    session_id: &str,
    user_id: &str,
    content_parts: Vec<ContentBlock>,
    meta: BTreeMap<String, Value>,
) -> AgentRequest {
    let mut msg = Message::new();
    msg.role = Some(qwenpaw_types::schemas::Role::User);
    msg.content = content_parts;
    msg.completed();

    let mut metadata = meta;
    metadata.insert("channel".to_string(), json!(channel));
    AgentRequest {
        input: vec![msg],
        session_id: Some(session_id.to_string()),
        user_id: Some(user_id.to_string()),
        stream: false,
        metadata: Some(metadata),
        extra: BTreeMap::new(),
    }
}

/// Extract reply text from [`Event`]s produced by a [`ProcessHandler`].
pub fn extract_reply_text_from_events(events: &[Event]) -> String {
    let mut out = Vec::new();
    for ev in events {
        if let Some(msg_val) = ev.extra.get("message") {
            if let Ok(msg) = serde_json::from_value::<Message>(msg_val.clone()) {
                let text = msg.text_content();
                if !text.is_empty() {
                    out.push(text);
                }
            }
        } else if let Some(ref data) = ev.data {
            if let Some(text) = data.get("text").and_then(Value::as_str) {
                if !text.is_empty() {
                    out.push(text.to_string());
                }
            }
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderer_formats_tools_strips_headlines_and_normalizes_cjk() {
        let renderer = ChannelRenderer::default();
        let mut msg = Message::assistant("⟦Headline⟧ **中文。**继续");
        msg.completed();
        let parts = renderer.message_to_parts(&msg);
        assert_eq!(parts.len(), 1);
        let text = parts[0].as_text().unwrap();
        assert!(!text.contains("Headline"));
        assert!(text.contains("中文"));

        let mut call_msg = Message::new();
        call_msg.r#type = MessageType::FunctionCall;
        call_msg.add_content(ContentBlock::data(json!({
            "name": "read_file",
            "arguments": "{\"file_path\": \"README.md\"}"
        })));
        let call_parts = renderer.message_to_parts(&call_msg);
        assert_eq!(call_parts.len(), 1);
        assert!(call_parts[0].as_text().unwrap().contains("read_file"));

        // Plain-text renderer strips markdown and emojis
        let plain = ChannelRenderer::plain_text();
        let rendered = plain.render_plain_text(&[ContentBlock::text("## **Hello** `world`")]);
        assert_eq!(rendered, "Hello `world`");

        // Chunking respects max chars
        let chunks = split_message_chunks("line1\nline2\nline3\nline4", 12);
        assert!(chunks.len() >= 2);
        assert!(chunks.iter().all(|c| c.chars().count() <= 12));
    }

    #[tokio::test]
    async fn send_approval_notification_handles_non_ascii_request_id_across_byte_8() {
        use std::sync::Mutex;

        struct CaptureChannel {
            sent: Mutex<Vec<(ChannelTarget, Vec<ContentBlock>, Value)>>,
        }

        #[async_trait]
        impl Channel for CaptureChannel {
            fn key(&self) -> &str {
                "mock"
            }

            fn descriptor(&self) -> ChannelDescriptor {
                ChannelDescriptor {
                    key: "mock".to_string(),
                    label: "Mock".to_string(),
                    description: String::new(),
                    is_builtin: false,
                    tier: 0,
                    supports_webhook: false,
                    supports_websocket: false,
                    supports_qrcode: false,
                    supports_streaming: false,
                    identity_fields: Vec::new(),
                }
            }

            async fn start(&self) -> Result<()> {
                Ok(())
            }

            async fn stop(&self) -> Result<()> {
                Ok(())
            }

            async fn health(&self) -> ChannelHealth {
                ChannelHealth::stopped("mock")
            }

            async fn send(
                &self,
                to: &ChannelTarget,
                content: &[ContentBlock],
                meta: &Value,
            ) -> Result<()> {
                self.sent
                    .lock()
                    .unwrap()
                    .push((to.clone(), content.to_vec(), meta.clone()));
                Ok(())
            }
        }

        let ch = CaptureChannel {
            sent: Mutex::new(Vec::new()),
        };
        let target = ChannelTarget::new("mock", "u1", "sess-1");
        ch.send_approval_notification(&target, "req__🔥_1234", "exec", "high", "summary")
            .await
            .expect("send_approval_notification must not panic on UTF-8 boundary");

        let sent = ch.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let body = sent[0].1[0].as_text().expect("text block");
        assert_eq!(
            body,
            "🛡️ **Approval Required** (`req__🔥_1`)\n• Tool: `exec`\n• Severity: `high`\n\nsummary"
        );
        assert_eq!(sent[0].2["approval_request_id"], "req__🔥_1234");
        assert_eq!(sent[0].2["tool_name"], "exec");
        assert_eq!(sent[0].2["severity"], "high");
    }
}
