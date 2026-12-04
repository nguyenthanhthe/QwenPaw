//! Discord channel: Gateway v10 WebSocket client (Hello / Identify / Heartbeat
//! / Dispatch `MESSAGE_CREATE`), REST channel message send with 2000-char
//! chunking, and Interactions webhook handler.
//!
//! Mirrors `plugins/channel/discord/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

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
    build_agent_request, build_http_client, extract_reply_text_from_events, split_message_chunks,
    Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://discord.com/api/v10";
const DEFAULT_GATEWAY_URL: &str = "wss://gateway.discord.gg/?v=10&encoding=json";
const DISCORD_MAX_MESSAGE_CHARS: usize = 2000;
/// Default intents: GUILDS | GUILD_MESSAGES | DIRECT_MESSAGES | MESSAGE_CONTENT.
pub const DEFAULT_DISCORD_INTENTS: u64 = (1 << 0) | (1 << 9) | (1 << 12) | (1 << 15);

/// Configuration for [`DiscordChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscordConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_gateway_url")]
    pub gateway_url: String,
    #[serde(default = "default_intents")]
    pub intents: u64,
    #[serde(default)]
    pub connect_gateway: bool,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}
fn default_gateway_url() -> String {
    DEFAULT_GATEWAY_URL.to_string()
}
fn default_intents() -> u64 {
    DEFAULT_DISCORD_INTENTS
}

impl Default for DiscordConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            bot_prefix: String::new(),
            api_base: default_api_base(),
            gateway_url: default_gateway_url(),
            intents: default_intents(),
            connect_gateway: false,
        }
    }
}

/// Native async Discord Gateway v10 + REST channel adapter.
pub struct DiscordChannel {
    config: DiscordConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    last_sequence: Arc<AtomicI64>,
    health: Arc<RwLock<ChannelHealth>>,
    gw_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for DiscordChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscordChannel")
            .field("api_base", &self.config.api_base)
            .finish_non_exhaustive()
    }
}

impl DiscordChannel {
    pub fn new(config: DiscordConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            last_sequence: Arc::new(AtomicI64::new(-1)),
            health: Arc::new(RwLock::new(ChannelHealth::stopped("discord"))),
            gw_task: Mutex::new(None),
        }
    }

    /// Build Discord Gateway Op 2 `IDENTIFY` payload.
    pub fn build_identify_frame(&self) -> Value {
        json!({
            "op": 2,
            "d": {
                "token": self.config.bot_token,
                "intents": self.config.intents,
                "properties": {
                    "os": std::env::consts::OS,
                    "browser": "qwenpaw-rust",
                    "device": "qwenpaw-rust",
                }
            }
        })
    }

    /// Build Discord Gateway Op 1 `HEARTBEAT` payload with the latest sequence number.
    pub fn build_heartbeat_frame(&self) -> Value {
        let seq = self.last_sequence.load(Ordering::SeqCst);
        if seq < 0 {
            json!({ "op": 1, "d": Value::Null })
        } else {
            json!({ "op": 1, "d": seq })
        }
    }

    /// Fetch the Gateway WebSocket URL via `GET /gateway/bot`.
    pub async fn fetch_gateway_url(&self) -> Result<String> {
        let url = format!("{}/gateway/bot", self.config.api_base.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .header("Authorization", format!("Bot {}", self.config.bot_token))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Discord gateway fetch failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Discord gateway parse failed: {e}")))?;
        let base = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(&self.config.gateway_url);
        if base.contains('?') {
            Ok(base.to_string())
        } else {
            Ok(format!("{base}/?v=10&encoding=json"))
        }
    }

    /// Connect to a Discord Gateway WebSocket URL, run Hello/Identify/Heartbeat/Dispatch
    /// until the socket closes, and return the count of processed events.
    pub async fn run_gateway_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("Discord WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();
        let mut heartbeat_interval: Option<Duration> = None;
        let mut processed = 0usize;

        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("Discord WS read error: {e}")))?;
            match msg {
                WsMessage::Text(text) => {
                    let payload: Value = match serde_json::from_str(&text) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if let Some(seq) = payload.get("s").and_then(Value::as_i64) {
                        self.last_sequence.store(seq, Ordering::SeqCst);
                    }
                    let op = payload.get("op").and_then(Value::as_i64).unwrap_or(-1);
                    match op {
                        10 => {
                            // HELLO -> send IDENTIFY + immediate heartbeat
                            if let Some(ms) = payload
                                .pointer("/d/heartbeat_interval")
                                .and_then(Value::as_u64)
                            {
                                heartbeat_interval = Some(Duration::from_millis(ms.max(100)));
                            }
                            let identify = self.build_identify_frame().to_string();
                            write.send(WsMessage::Text(identify)).await.map_err(|e| {
                                QwenPawError::Channel(format!("Discord identify send failed: {e}"))
                            })?;
                            let hb = self.build_heartbeat_frame().to_string();
                            write.send(WsMessage::Text(hb)).await.map_err(|e| {
                                QwenPawError::Channel(format!("Discord heartbeat send failed: {e}"))
                            })?;
                        }
                        1 => {
                            // Server requested immediate heartbeat
                            let hb = self.build_heartbeat_frame().to_string();
                            let _ = write.send(WsMessage::Text(hb)).await;
                        }
                        0 => {
                            processed += 1;
                            let ev_name = payload.get("t").and_then(Value::as_str).unwrap_or("");
                            if ev_name == "MESSAGE_CREATE" {
                                if let Some(d) = payload.get("d") {
                                    let _ = self.handle_message_create(d).await;
                                }
                            }
                        }
                        _ => {}
                    }
                    if let Some(interval) = heartbeat_interval {
                        let mut h = self.health.write().await;
                        h.metrics.insert(
                            "heartbeat_interval_ms".to_string(),
                            json!(interval.as_millis()),
                        );
                    }
                }
                WsMessage::Ping(p) => {
                    let _ = write.send(WsMessage::Pong(p)).await;
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Ok(processed)
    }

    async fn handle_message_create(&self, data: &Value) -> Result<String> {
        // Ignore bot messages
        if data
            .pointer("/author/bot")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok(String::new());
        }
        let channel_id = data.get("channel_id").and_then(Value::as_str).unwrap_or("");
        let author_id = data
            .pointer("/author/id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let content = data
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if channel_id.is_empty() || content.is_empty() {
            return Ok(String::new());
        }

        let mut meta = BTreeMap::new();
        meta.insert("channel_id".to_string(), json!(channel_id));
        if let Some(mid) = data.get("id").and_then(Value::as_str) {
            meta.insert("message_id".to_string(), json!(mid));
        }

        let session_id = format!("discord:{channel_id}");
        let req = build_agent_request(
            "discord",
            &session_id,
            author_id,
            vec![ContentBlock::text(content)],
            meta,
        );
        let reply = match &self.process {
            Some(handler) => extract_reply_text_from_events(&handler.process(req).await?),
            None => String::new(),
        };
        if !reply.is_empty() {
            let target = ChannelTarget::new("discord", channel_id, session_id);
            let _ = self
                .send(&target, &[ContentBlock::text(reply.clone())], &json!({}))
                .await;
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(reply)
    }
}

#[async_trait]
impl Channel for DiscordChannel {
    fn key(&self) -> &str {
        "discord"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "discord".to_string(),
            label: "Discord".to_string(),
            description: "Discord Gateway v10 WebSocket + REST channel".to_string(),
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
        if self.config.connect_gateway {
            let ws_url = self.config.gateway_url.clone();
            let runner = DiscordChannel {
                config: self.config.clone(),
                http: self.http.clone(),
                process: self.process.clone(),
                renderer: self.renderer.clone(),
                last_sequence: self.last_sequence.clone(),
                health: self.health.clone(),
                gw_task: Mutex::new(None),
            };
            let handle = tokio::spawn(async move {
                if let Err(err) = runner.run_gateway_once(&ws_url).await {
                    let mut h = runner.health.write().await;
                    h.status = ChannelStatus::Degraded;
                    h.connected = false;
                    h.last_error = Some(err.to_string());
                }
            });
            *self.gw_task.lock().await = Some(handle);
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        if let Some(handle) = self.gw_task.lock().await.take() {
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
        let channel_id = meta
            .get("channel_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        if text.is_empty() {
            return Ok(());
        }

        let url = format!(
            "{}/channels/{}/messages",
            self.config.api_base.trim_end_matches('/'),
            channel_id
        );
        let chunks = split_message_chunks(&text, DISCORD_MAX_MESSAGE_CHARS);
        for chunk in chunks {
            let resp = self
                .http
                .post(&url)
                .header("Authorization", format!("Bot {}", self.config.bot_token))
                .json(&json!({ "content": chunk }))
                .send()
                .await
                .map_err(|e| QwenPawError::Channel(format!("Discord REST send failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(QwenPawError::Channel(format!(
                    "Discord REST send HTTP {}",
                    resp.status()
                )));
            }
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let payload = req.json_body()?;
        let kind = payload.get("type").and_then(Value::as_i64).unwrap_or(0);
        if kind == 1 {
            // Discord Interaction PING
            return Ok(WebhookResponse::ok_json(&json!({ "type": 1 })));
        }
        if kind == 2 {
            let cmd = payload
                .pointer("/data/name")
                .and_then(Value::as_str)
                .unwrap_or("command");
            let user_id = payload
                .pointer("/member/user/id")
                .or_else(|| payload.pointer("/user/id"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let channel_id = payload
                .get("channel_id")
                .and_then(Value::as_str)
                .unwrap_or(user_id);
            let agent_req = build_agent_request(
                "discord",
                &format!("discord:{channel_id}"),
                user_id,
                vec![ContentBlock::text(format!("/{cmd}"))],
                BTreeMap::new(),
            );
            let reply = match &self.process {
                Some(handler) => extract_reply_text_from_events(&handler.process(agent_req).await?),
                None => "OK".to_string(),
            };
            return Ok(WebhookResponse::ok_json(&json!({
                "type": 4,
                "data": { "content": reply }
            })));
        }
        Ok(WebhookResponse::ok_json(&json!({ "ok": true })))
    }
}
