//! Slack channel: Socket Mode WebSocket client (`apps.connections.open` +
//! `envelope_id` ACK), Web API `chat.postMessage`, and Events API webhook
//! `v0=` HMAC-SHA256 verification + `url_verification` challenge.
//!
//! Mirrors `plugins/channel/slack/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events,
    hmac_sha256_hex, split_message_chunks, Channel, ChannelDescriptor, ChannelHealth,
    ChannelRenderer, ChannelStatus, ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://slack.com/api";
const SLACK_MAX_TEXT_CHARS: usize = 3000;

/// Configuration for [`SlackChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub app_token: String,
    #[serde(default)]
    pub signing_secret: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default)]
    pub connect_socket_mode: bool,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}

impl Default for SlackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            app_token: String::new(),
            signing_secret: String::new(),
            bot_prefix: String::new(),
            api_base: default_api_base(),
            connect_socket_mode: false,
        }
    }
}

/// Native async Slack Socket Mode + Web API + Events webhook adapter.
pub struct SlackChannel {
    config: SlackConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: Arc<RwLock<ChannelHealth>>,
    ws_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for SlackChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackChannel")
            .field("api_base", &self.config.api_base)
            .finish_non_exhaustive()
    }
}

impl SlackChannel {
    pub fn new(config: SlackConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            health: Arc::new(RwLock::new(ChannelHealth::stopped("slack"))),
            ws_task: Mutex::new(None),
        }
    }

    /// Compute Slack Events API signature (`v0=<hex(hmac_sha256(secret, "v0:{ts}:{body}"))>`).
    pub fn compute_signature(signing_secret: &str, timestamp: &str, body: &[u8]) -> String {
        let mut base = format!("v0:{timestamp}:").into_bytes();
        base.extend_from_slice(body);
        format!("v0={}", hmac_sha256_hex(signing_secret.as_bytes(), &base))
    }

    /// Verify Slack webhook headers in constant time.
    pub fn verify_signature(&self, timestamp: &str, signature: &str, body: &[u8]) -> bool {
        if self.config.signing_secret.is_empty() {
            return true;
        }
        let expected = Self::compute_signature(&self.config.signing_secret, timestamp, body);
        ct_eq_str(signature.trim(), &expected)
    }

    /// Open a Socket Mode WebSocket URL via `POST /api/apps.connections.open`.
    pub async fn open_socket_mode_url(&self) -> Result<String> {
        let url = format!(
            "{}/apps.connections.open",
            self.config.api_base.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.app_token)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Slack connections.open failed: {e}")))?;
        let body: Value = resp.json().await.map_err(|e| {
            QwenPawError::Channel(format!("Slack connections.open parse failed: {e}"))
        })?;
        if !body.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            return Err(QwenPawError::Channel(format!(
                "Slack connections.open error: {}",
                body.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            )));
        }
        body.get("url")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| QwenPawError::Channel("Slack Socket Mode URL missing".to_string()))
    }

    /// Handle one Slack Socket Mode envelope JSON string and return optional ACK JSON.
    pub async fn handle_socket_envelope(&self, raw: &str) -> Result<Option<String>> {
        let env: Value = serde_json::from_str(raw)?;
        let ack = env
            .get("envelope_id")
            .and_then(Value::as_str)
            .map(|id| json!({ "envelope_id": id }).to_string());

        let env_type = env.get("type").and_then(Value::as_str).unwrap_or("");
        if env_type == "events_api" {
            if let Some(event) = env.pointer("/payload/event") {
                let _ = self.dispatch_slack_event(event).await;
            }
        }
        Ok(ack)
    }

    /// Connect to a Slack Socket Mode WS URL and service envelopes until closed.
    pub async fn run_socket_mode_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("Slack WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();
        let mut count = 0usize;

        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("Slack WS read error: {e}")))?;
            match msg {
                WsMessage::Text(text) => {
                    count += 1;
                    if let Some(ack) = self.handle_socket_envelope(&text).await? {
                        write.send(WsMessage::Text(ack)).await.map_err(|e| {
                            QwenPawError::Channel(format!("Slack WS ACK send error: {e}"))
                        })?;
                    }
                }
                WsMessage::Ping(p) => {
                    let _ = write.send(WsMessage::Pong(p)).await;
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Ok(count)
    }

    async fn dispatch_slack_event(&self, event: &Value) -> Result<String> {
        // Ignore bot-authored messages to avoid loops
        if event.get("bot_id").is_some()
            || event.get("subtype").and_then(Value::as_str) == Some("bot_message")
        {
            return Ok(String::new());
        }
        let ev_type = event.get("type").and_then(Value::as_str).unwrap_or("");
        if !matches!(ev_type, "message" | "app_mention") {
            return Ok(String::new());
        }
        let channel = event.get("channel").and_then(Value::as_str).unwrap_or("");
        let user = event
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let text = event
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if channel.is_empty() || text.is_empty() {
            return Ok(String::new());
        }

        let thread_ts = event
            .get("thread_ts")
            .or_else(|| event.get("ts"))
            .and_then(Value::as_str);
        let mut meta = BTreeMap::new();
        meta.insert("channel".to_string(), json!(channel));
        if let Some(ts) = thread_ts {
            meta.insert("thread_ts".to_string(), json!(ts));
        }

        let session_id = match thread_ts {
            Some(ts) => format!("slack:{channel}:{ts}"),
            None => format!("slack:{channel}"),
        };
        let req = build_agent_request(
            "slack",
            &session_id,
            user,
            vec![ContentBlock::text(text)],
            meta,
        );
        let reply = match &self.process {
            Some(handler) => extract_reply_text_from_events(&handler.process(req).await?),
            None => String::new(),
        };
        if !reply.is_empty() {
            let target = ChannelTarget::new("slack", channel, session_id);
            let mut send_meta = json!({ "channel": channel });
            if let Some(ts) = thread_ts {
                send_meta["thread_ts"] = json!(ts);
            }
            let _ = self
                .send(&target, &[ContentBlock::text(reply.clone())], &send_meta)
                .await;
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(reply)
    }
}

#[async_trait]
impl Channel for SlackChannel {
    fn key(&self) -> &str {
        "slack"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "slack".to_string(),
            label: "Slack".to_string(),
            description: "Slack Socket Mode WS + Web API + Events webhook channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["bot_token".to_string()],
        }
    }

    async fn start(&self) -> Result<()> {
        {
            let mut h = self.health.write().await;
            h.status = ChannelStatus::Running;
            h.connected = true;
            h.last_error = None;
            h.last_activity_at = Some(Utc::now());
        }
        if self.config.connect_socket_mode {
            let ws_url = self.open_socket_mode_url().await?;
            let runner = SlackChannel {
                config: self.config.clone(),
                http: self.http.clone(),
                process: self.process.clone(),
                renderer: self.renderer.clone(),
                health: self.health.clone(),
                ws_task: Mutex::new(None),
            };
            let handle = tokio::spawn(async move {
                if let Err(err) = runner.run_socket_mode_once(&ws_url).await {
                    let mut h = runner.health.write().await;
                    h.status = ChannelStatus::Degraded;
                    h.connected = false;
                    h.last_error = Some(err.to_string());
                }
            });
            *self.ws_task.lock().await = Some(handle);
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        if let Some(handle) = self.ws_task.lock().await.take() {
            handle.abort();
        }
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Stopped;
        h.connected = false;
        Ok(())
    }

    async fn health(&self) -> ChannelHealth {
        self.health.read().await.clone()
    }

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let channel = meta
            .get("channel")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let thread_ts = meta
            .get("thread_ts")
            .and_then(Value::as_str)
            .or_else(|| to.meta.get("thread_ts").and_then(Value::as_str));

        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        if text.is_empty() {
            return Ok(());
        }

        let url = format!(
            "{}/chat.postMessage",
            self.config.api_base.trim_end_matches('/')
        );
        for chunk in split_message_chunks(&text, SLACK_MAX_TEXT_CHARS) {
            let mut body = json!({
                "channel": channel,
                "text": chunk,
                "blocks": [{
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": chunk }
                }]
            });
            if let Some(ts) = thread_ts {
                body["thread_ts"] = json!(ts);
            }
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.config.bot_token)
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    QwenPawError::Channel(format!("Slack chat.postMessage failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(QwenPawError::Channel(format!(
                    "Slack chat.postMessage HTTP {}",
                    resp.status()
                )));
            }
            let parsed: Value = resp.json().await.unwrap_or_else(|_| json!({"ok": true}));
            if parsed.get("ok").and_then(Value::as_bool) == Some(false) {
                return Err(QwenPawError::Channel(format!(
                    "Slack chat.postMessage error: {}",
                    parsed
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                )));
            }
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.signing_secret.is_empty() {
            let ts = req.header("x-slack-request-timestamp").unwrap_or("");
            let sig = req.header("x-slack-signature").unwrap_or("");
            if !self.verify_signature(ts, sig, &req.body) {
                return Ok(WebhookResponse::unauthorized("Invalid Slack signature"));
            }
        }
        let payload = req.json_body()?;
        if payload.get("type").and_then(Value::as_str) == Some("url_verification") {
            let challenge = payload
                .get("challenge")
                .and_then(Value::as_str)
                .unwrap_or("");
            return Ok(WebhookResponse::ok_json(&json!({ "challenge": challenge })));
        }
        if payload.get("type").and_then(Value::as_str) == Some("event_callback") {
            if let Some(event) = payload.get("event") {
                let _ = self.dispatch_slack_event(event).await?;
            }
        }
        Ok(WebhookResponse::ok_json(&json!({ "ok": true })))
    }
}
