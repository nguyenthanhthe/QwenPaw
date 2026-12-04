//! WeChat iLink channel: HTTP long-poll (`getupdates`), `sendmessage` REST,
//! and QR-code auth custody integration (`liteapp.weixin.qq.com`).
//!
//! Mirrors `plugins/channel/wechat/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

use crate::base::{
    build_agent_request, build_http_client, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, QrLoginState, QrStatus, WebhookRequest, WebhookResponse,
};
use crate::manager::{render_qr_ascii, render_qr_svg};

const DEFAULT_ILINK_BASE: &str = "https://ilinkai.weixin.qq.com";
const WECHAT_QR_URL_PREFIX: &str = "https://liteapp.weixin.qq.com/q/7GiQu1";

/// Configuration for [`WeChatChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeChatConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_bot_type")]
    pub bot_type: u32,
}

fn default_base_url() -> String {
    DEFAULT_ILINK_BASE.to_string()
}
fn default_bot_type() -> u32 {
    3
}

impl Default for WeChatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            bot_prefix: String::new(),
            base_url: default_base_url(),
            bot_type: default_bot_type(),
        }
    }
}

/// Native async WeChat iLink channel adapter.
pub struct WeChatChannel {
    config: WeChatConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    sync_cursor: Mutex<String>,
    qr_state: RwLock<QrStatus>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for WeChatChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeChatChannel")
            .field("base_url", &self.config.base_url)
            .finish_non_exhaustive()
    }
}

impl WeChatChannel {
    pub fn new(config: WeChatConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(35),
            process,
            renderer: ChannelRenderer::plain_text(),
            sync_cursor: Mutex::new(String::new()),
            qr_state: RwLock::new(QrStatus::idle()),
            health: RwLock::new(ChannelHealth::stopped("wechat")),
        }
    }

    /// Build a standard WeChat iLink QR scan URL and populate `qr_status`.
    pub async fn begin_qr_login(&self, qrcode_ticket: &str) -> Result<QrStatus> {
        let scan_url = format!(
            "{WECHAT_QR_URL_PREFIX}?qrcode={qrcode_ticket}&bot_type={}",
            self.config.bot_type
        );
        let status = QrStatus {
            session_id: Some(qrcode_ticket.to_string()),
            state: QrLoginState::Pending,
            scan_url: Some(scan_url.clone()),
            qr_svg: Some(render_qr_svg(&scan_url)?),
            qr_ascii: Some(render_qr_ascii(&scan_url)?),
            expires_at: Some(Utc::now() + chrono::Duration::seconds(300)),
            message: Some("Scan with WeChat to link bot".to_string()),
            credentials: BTreeMap::new(),
        };
        *self.qr_state.write().await = status.clone();
        Ok(status)
    }

    /// Perform one `ilink/bot/getupdates` long-poll request and dispatch messages.
    pub async fn poll_updates_once(&self) -> Result<usize> {
        let cursor = self.sync_cursor.lock().await.clone();
        let url = format!(
            "{}/ilink/bot/getupdates",
            self.config.base_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.bot_token)
            .json(&json!({ "get_updates_buf": cursor }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeChat getupdates failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeChat getupdates parse failed: {e}")))?;
        if let Some(next_buf) = body.get("get_updates_buf").and_then(Value::as_str) {
            *self.sync_cursor.lock().await = next_buf.to_string();
        }

        let msgs = body
            .get("msgs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut count = 0usize;
        for msg in msgs {
            let from = msg
                .get("from_user_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let text = msg
                .pointer("/item_list/0/text_item/text")
                .or_else(|| msg.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !text.is_empty() {
                let session_id = format!("wechat:{from}");
                let req = build_agent_request(
                    "wechat",
                    &session_id,
                    from,
                    vec![ContentBlock::text(text)],
                    BTreeMap::new(),
                );
                if let Some(ref handler) = self.process {
                    let reply = extract_reply_text_from_events(&handler.process(req).await?);
                    if !reply.is_empty() {
                        let target = ChannelTarget::new("wechat", from, session_id);
                        let _ = self
                            .send(&target, &[ContentBlock::text(reply)], &json!({}))
                            .await;
                    }
                }
                count += 1;
            }
        }
        Ok(count)
    }
}

#[async_trait]
impl Channel for WeChatChannel {
    fn key(&self) -> &str {
        "wechat"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "wechat".to_string(),
            label: "WeChat".to_string(),
            description: "WeChat iLink HTTP long-poll + QR auth custody channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: true,
            supports_streaming: false,
            identity_fields: vec!["bot_token".to_string()],
        }
    }

    async fn start(&self) -> Result<()> {
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Running;
        h.connected = true;
        h.last_error = None;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let mut h = self.health.write().await;
        h.status = ChannelStatus::Stopped;
        h.connected = false;
        Ok(())
    }

    async fn health(&self) -> ChannelHealth {
        self.health.read().await.clone()
    }

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let mut text = self.renderer.render_plain_text(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let url = format!(
            "{}/ilink/bot/sendmessage",
            self.config.base_url.trim_end_matches('/')
        );
        let mut msg = json!({
            "to_user_id": to.to_handle(),
            "message_type": 2,
            "item_list": [{
                "type": 1,
                "text_item": { "text": text }
            }]
        });
        if let Some(ctx_tok) = meta.get("context_token").and_then(Value::as_str) {
            msg["context_token"] = json!(ctx_tok);
        }
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.bot_token)
            .json(&json!({ "msg": msg }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeChat sendmessage failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "WeChat sendmessage HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let payload = req.json_body()?;
        let from = payload
            .get("from_user_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let text = payload
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let reply = if !text.is_empty() {
            let agent_req = build_agent_request(
                "wechat",
                &format!("wechat:{from}"),
                from,
                vec![ContentBlock::text(text)],
                BTreeMap::new(),
            );
            match &self.process {
                Some(h) => extract_reply_text_from_events(&h.process(agent_req).await?),
                None => String::new(),
            }
        } else {
            String::new()
        };
        Ok(WebhookResponse::ok_json(
            &json!({ "ok": true, "reply": reply }),
        ))
    }

    async fn qr_status(&self) -> Result<QrStatus> {
        Ok(self.qr_state.read().await.clone())
    }
}
