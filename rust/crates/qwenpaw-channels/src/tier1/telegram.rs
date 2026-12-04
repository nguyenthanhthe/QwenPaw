//! Telegram Bot API channel: `getUpdates` long-poll loop, webhook verification
//! (`X-Telegram-Bot-Api-Secret-Token`), and REST `sendMessage` / `sendPhoto` /
//! `sendDocument` / `sendAudio` / `sendVideo`.
//!
//! Mirrors `plugins/channel/telegram/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::{ContentBlock, ContentType};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_media_from_blocks,
    extract_reply_text_from_events, split_message_chunks, Channel, ChannelDescriptor,
    ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget, ProcessHandler, WebhookRequest,
    WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://api.telegram.org";
const TELEGRAM_MAX_TEXT_CHARS: usize = 4096;

/// Configuration for [`TelegramChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default)]
    pub webhook_secret_token: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_parse_mode")]
    pub parse_mode: String,
    /// When `true`, `start()` spawns the `getUpdates` long-poll background task.
    #[serde(default)]
    pub enable_polling: bool,
    #[serde(default = "default_poll_timeout")]
    pub poll_timeout_secs: u64,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}
fn default_parse_mode() -> String {
    "Markdown".to_string()
}
fn default_poll_timeout() -> u64 {
    25
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            bot_prefix: String::new(),
            webhook_secret_token: String::new(),
            api_base: default_api_base(),
            parse_mode: default_parse_mode(),
            enable_polling: false,
            poll_timeout_secs: default_poll_timeout(),
        }
    }
}

/// Native async Telegram Bot API channel adapter.
pub struct TelegramChannel {
    config: TelegramConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    last_update_id: Arc<AtomicI64>,
    health: Arc<RwLock<ChannelHealth>>,
    poll_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for TelegramChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramChannel")
            .field("api_base", &self.config.api_base)
            .finish_non_exhaustive()
    }
}

impl TelegramChannel {
    pub fn new(config: TelegramConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            http: build_http_client(config.poll_timeout_secs + 15),
            config,
            process,
            renderer: ChannelRenderer::default(),
            last_update_id: Arc::new(AtomicI64::new(0)),
            health: Arc::new(RwLock::new(ChannelHealth::stopped("telegram"))),
            poll_task: Mutex::new(None),
        }
    }

    fn endpoint(&self, method: &str) -> String {
        format!(
            "{}/bot{}/{}",
            self.config.api_base.trim_end_matches('/'),
            self.config.bot_token,
            method
        )
    }

    /// Call Telegram `sendMessage` with automatic 4096-character chunking.
    pub async fn send_text_message(
        &self,
        chat_id: &str,
        text: &str,
        reply_to_message_id: Option<i64>,
    ) -> Result<()> {
        let chunks = split_message_chunks(text, TELEGRAM_MAX_TEXT_CHARS);
        let url = self.endpoint("sendMessage");
        for (idx, chunk) in chunks.iter().enumerate() {
            let mut body = json!({
                "chat_id": chat_id,
                "text": chunk,
            });
            if !self.config.parse_mode.is_empty() {
                body["parse_mode"] = json!(self.config.parse_mode);
            }
            if idx == 0 {
                if let Some(mid) = reply_to_message_id {
                    body["reply_to_message_id"] = json!(mid);
                }
            }
            let resp =
                self.http.post(&url).json(&body).send().await.map_err(|e| {
                    QwenPawError::Channel(format!("Telegram sendMessage failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(QwenPawError::Channel(format!(
                    "Telegram sendMessage HTTP {}",
                    resp.status()
                )));
            }
        }
        Ok(())
    }

    /// Call Telegram `sendPhoto` / `sendDocument` / `sendAudio` / `sendVideo`.
    pub async fn send_media_item(
        &self,
        chat_id: &str,
        kind: ContentType,
        url_or_file_id: &str,
        caption: Option<&str>,
    ) -> Result<()> {
        let (method, field) = match kind {
            ContentType::Image => ("sendPhoto", "photo"),
            ContentType::Audio => ("sendAudio", "audio"),
            ContentType::Video => ("sendVideo", "video"),
            _ => ("sendDocument", "document"),
        };
        let mut body = json!({
            "chat_id": chat_id,
            field: url_or_file_id,
        });
        if let Some(cap) = caption {
            if !cap.is_empty() {
                body["caption"] = json!(cap);
            }
        }
        let resp = self
            .http
            .post(self.endpoint(method))
            .json(&body)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Telegram {method} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Telegram {method} HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// Execute a single `getUpdates` poll call and dispatch every received update.
    pub async fn poll_updates_once(&self) -> Result<usize> {
        let offset = self.last_update_id.load(Ordering::SeqCst);
        let url = self.endpoint("getUpdates");
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "offset": offset,
                "timeout": self.config.poll_timeout_secs,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Telegram getUpdates failed: {e}")))?;

        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Telegram getUpdates parse failed: {e}")))?;
        let updates = body
            .get("result")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut count = 0usize;
        for update in updates {
            if let Some(uid) = update.get("update_id").and_then(Value::as_i64) {
                self.last_update_id.store(uid + 1, Ordering::SeqCst);
            }
            self.process_update(&update).await?;
            count += 1;
        }
        Ok(count)
    }

    /// Process one Telegram `Update` JSON object (from webhook or `getUpdates`).
    pub async fn process_update(&self, update: &Value) -> Result<String> {
        let msg = update
            .get("message")
            .or_else(|| update.get("edited_message"))
            .or_else(|| update.pointer("/callback_query/message"));
        let Some(msg) = msg else {
            return Ok(String::new());
        };

        let chat_id = match msg.pointer("/chat/id") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.clone(),
            _ => return Ok(String::new()),
        };
        let sender_id = match update
            .pointer("/callback_query/from/id")
            .or_else(|| msg.pointer("/from/id"))
        {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.clone(),
            _ => chat_id.clone(),
        };
        let text = update
            .pointer("/callback_query/data")
            .or_else(|| msg.get("text"))
            .or_else(|| msg.get("caption"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if text.is_empty() {
            return Ok(String::new());
        }

        let mut meta = BTreeMap::new();
        meta.insert("chat_id".to_string(), json!(chat_id));
        let reply_mid = msg.get("message_id").and_then(Value::as_i64);
        if let Some(mid) = reply_mid {
            meta.insert("message_id".to_string(), json!(mid));
        }
        let session_id = format!("telegram:{chat_id}");
        let req = build_agent_request(
            "telegram",
            &session_id,
            &sender_id,
            vec![ContentBlock::text(text)],
            meta,
        );

        let reply = match &self.process {
            Some(handler) => extract_reply_text_from_events(&handler.process(req).await?),
            None => String::new(),
        };

        if !reply.is_empty() {
            let formatted = if self.config.bot_prefix.is_empty() {
                reply.clone()
            } else {
                format!("{}{reply}", self.config.bot_prefix)
            };
            let _ = self
                .send_text_message(&chat_id, &formatted, reply_mid)
                .await;
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(reply)
    }
}

#[async_trait]
impl Channel for TelegramChannel {
    fn key(&self) -> &str {
        "telegram"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "telegram".to_string(),
            label: "Telegram".to_string(),
            description: "Telegram Bot API long-poll/webhook + media REST channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: false,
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
        if self.config.enable_polling {
            let runner = TelegramChannel {
                config: self.config.clone(),
                http: self.http.clone(),
                process: self.process.clone(),
                renderer: self.renderer.clone(),
                last_update_id: self.last_update_id.clone(),
                health: self.health.clone(),
                poll_task: Mutex::new(None),
            };
            let handle = tokio::spawn(async move {
                loop {
                    if let Err(err) = runner.poll_updates_once().await {
                        {
                            let mut h = runner.health.write().await;
                            h.status = ChannelStatus::Degraded;
                            h.last_error = Some(err.to_string());
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            });
            *self.poll_task.lock().await = Some(handle);
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        if let Some(handle) = self.poll_task.lock().await.take() {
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
        let chat_id = meta
            .get("chat_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let reply_mid = meta.get("reply_to_message_id").and_then(Value::as_i64);

        let text_blocks: Vec<ContentBlock> = content
            .iter()
            .filter(|b| matches!(b, ContentBlock::Text(_) | ContentBlock::Refusal(_)))
            .cloned()
            .collect();
        let text = self.renderer.render_markdown(&text_blocks);
        if !text.is_empty() {
            let formatted = if self.config.bot_prefix.is_empty() {
                text
            } else {
                format!("{}{text}", self.config.bot_prefix)
            };
            self.send_text_message(&chat_id, &formatted, reply_mid)
                .await?;
        }

        for (kind, url, caption) in extract_media_from_blocks(content) {
            self.send_media_item(&chat_id, kind, &url, caption.as_deref())
                .await?;
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.webhook_secret_token.is_empty() {
            let provided = req.header("x-telegram-bot-api-secret-token").unwrap_or("");
            if !ct_eq_str(provided, &self.config.webhook_secret_token) {
                return Ok(WebhookResponse::unauthorized(
                    "Invalid Telegram webhook secret token",
                ));
            }
        }
        let update = req.json_body()?;
        let _ = self.process_update(&update).await?;
        Ok(WebhookResponse::ok_json(&json!({ "ok": true })))
    }
}
