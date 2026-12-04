//! Tencent Yuanbao Bot channel: WebSocket + REST envelope framing, HMAC-SHA256
//! app_id/app_secret signing, and webhook dispatch.
//!
//! Mirrors `plugins/channel/yuanbao/`.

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
use tokio::sync::RwLock;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events,
    hmac_sha256_hex, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus,
    ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_WS_URL: &str = "wss://bot-wss.yuanbao.tencent.com/wss/connection";

/// Configuration for [`YuanbaoChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YuanbaoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_secret: String,
    #[serde(default = "default_ws_url")]
    pub ws_url: String,
    #[serde(default)]
    pub api_base: String,
    #[serde(default)]
    pub bot_prefix: String,
}

fn default_ws_url() -> String {
    DEFAULT_WS_URL.to_string()
}

impl Default for YuanbaoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: String::new(),
            app_secret: String::new(),
            ws_url: default_ws_url(),
            api_base: String::new(),
            bot_prefix: String::new(),
        }
    }
}

/// Native async Tencent Yuanbao Bot channel adapter.
pub struct YuanbaoChannel {
    config: YuanbaoConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for YuanbaoChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YuanbaoChannel")
            .field("app_id", &self.config.app_id)
            .finish_non_exhaustive()
    }
}

impl YuanbaoChannel {
    pub fn new(config: YuanbaoConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            health: RwLock::new(ChannelHealth::stopped("yuanbao")),
        }
    }

    /// Compute Yuanbao HMAC-SHA256 hex signature over `"{app_id}:{timestamp}:{nonce}"`.
    pub fn compute_auth_signature(
        app_id: &str,
        app_secret: &str,
        timestamp: &str,
        nonce: &str,
    ) -> String {
        let msg = format!("{app_id}:{timestamp}:{nonce}");
        hmac_sha256_hex(app_secret.as_bytes(), msg.as_bytes())
    }

    /// Handle one Yuanbao WebSocket envelope frame and return an optional response envelope.
    pub async fn handle_ws_frame(&self, raw: &str) -> Result<Option<String>> {
        let frame: Value = serde_json::from_str(raw)?;
        let cmd = frame.get("cmd").and_then(Value::as_str).unwrap_or("");
        if cmd == "ping" {
            return Ok(Some(json!({ "cmd": "pong" }).to_string()));
        }
        let seq = frame.get("seq").cloned().unwrap_or_else(|| json!(0));
        let session_id = frame
            .pointer("/body/session_id")
            .or_else(|| frame.get("session_id"))
            .and_then(Value::as_str)
            .unwrap_or("default");
        let sender_id = frame
            .pointer("/body/user_id")
            .and_then(Value::as_str)
            .unwrap_or(session_id);
        let text = frame
            .pointer("/body/text")
            .or_else(|| frame.pointer("/body/content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if text.is_empty() {
            return Ok(None);
        }

        let req = build_agent_request(
            "yuanbao",
            &format!("yuanbao:{session_id}"),
            sender_id,
            vec![ContentBlock::text(text)],
            BTreeMap::new(),
        );
        let reply = match &self.process {
            Some(h) => extract_reply_text_from_events(&h.process(req).await?),
            None => String::new(),
        };
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());

        Ok(Some(
            json!({
                "cmd": "reply",
                "seq": seq,
                "body": {
                    "session_id": session_id,
                    "text": reply,
                    "finished": true,
                }
            })
            .to_string(),
        ))
    }

    /// Connect to a Yuanbao WebSocket endpoint and process frames until closed.
    pub async fn run_ws_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("Yuanbao WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();
        let mut count = 0usize;
        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("Yuanbao WS read error: {e}")))?;
            match msg {
                WsMessage::Text(text) => {
                    count += 1;
                    if let Some(reply) = self.handle_ws_frame(&text).await? {
                        write.send(WsMessage::Text(reply)).await.map_err(|e| {
                            QwenPawError::Channel(format!("Yuanbao WS write error: {e}"))
                        })?;
                    }
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Ok(count)
    }
}

#[async_trait]
impl Channel for YuanbaoChannel {
    fn key(&self) -> &str {
        "yuanbao"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "yuanbao".to_string(),
            label: "Tencent Yuanbao".to_string(),
            description: "Tencent Yuanbao Bot WebSocket + REST envelope channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["app_id".to_string()],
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

    async fn send(
        &self,
        to: &ChannelTarget,
        content: &[ContentBlock],
        _meta: &Value,
    ) -> Result<()> {
        if self.config.api_base.is_empty() {
            return Err(QwenPawError::Channel(
                "Yuanbao api_base not configured for REST send".to_string(),
            ));
        }
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let ts = Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let sig =
            Self::compute_auth_signature(&self.config.app_id, &self.config.app_secret, &ts, &nonce);

        let url = format!(
            "{}/bot/messages/send",
            self.config.api_base.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .header("x-yuanbao-app-id", &self.config.app_id)
            .header("x-yuanbao-timestamp", &ts)
            .header("x-yuanbao-nonce", &nonce)
            .header("x-yuanbao-signature", sig)
            .json(&json!({
                "session_id": to.to_handle(),
                "text": text,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Yuanbao REST send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Yuanbao REST send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.app_secret.is_empty() {
            if let Some(sig) = req.header("x-yuanbao-signature") {
                let ts = req.header("x-yuanbao-timestamp").unwrap_or("");
                let nonce = req.header("x-yuanbao-nonce").unwrap_or("");
                let expected = Self::compute_auth_signature(
                    &self.config.app_id,
                    &self.config.app_secret,
                    ts,
                    nonce,
                );
                if !ct_eq_str(sig.trim(), &expected) {
                    return Ok(WebhookResponse::unauthorized("Invalid Yuanbao signature"));
                }
            }
        }
        let raw = req.body_str();
        match self.handle_ws_frame(&raw).await? {
            Some(reply_json) => Ok(WebhookResponse {
                status: 200,
                content_type: "application/json".to_string(),
                headers: BTreeMap::new(),
                body: reply_json.into_bytes(),
            }),
            None => Ok(WebhookResponse::ok_json(&json!({ "ok": true }))),
        }
    }
}
