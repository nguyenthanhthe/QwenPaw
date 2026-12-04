//! iMessage HTTP bridge channel adapter.
//!
//! Mirrors `plugins/channel/imessage/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_media_from_blocks,
    extract_reply_text_from_events, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer,
    ChannelStatus, ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

/// Configuration for [`IMessageChannel`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IMessageConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bridge_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub bot_prefix: String,
}

/// Native async iMessage HTTP bridge adapter.
pub struct IMessageChannel {
    config: IMessageConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for IMessageChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IMessageChannel")
            .field("bridge_url", &self.config.bridge_url)
            .finish_non_exhaustive()
    }
}

impl IMessageChannel {
    pub fn new(config: IMessageConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::plain_text(),
            health: RwLock::new(ChannelHealth::stopped("imessage")),
        }
    }
}

#[async_trait]
impl Channel for IMessageChannel {
    fn key(&self) -> &str {
        "imessage"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "imessage".to_string(),
            label: "iMessage".to_string(),
            description: "iMessage HTTP bridge adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec![],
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
        if self.config.bridge_url.is_empty() {
            return Err(QwenPawError::Channel(
                "iMessage bridge_url not configured".to_string(),
            ));
        }
        let mut text = self.renderer.render_plain_text(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let attachments: Vec<Value> = extract_media_from_blocks(content)
            .into_iter()
            .map(|(k, url, name)| json!({ "type": format!("{k:?}").to_lowercase(), "url": url, "filename": name }))
            .collect();

        let url = format!(
            "{}/api/messages/send",
            self.config.bridge_url.trim_end_matches('/')
        );
        let mut req = self.http.post(&url).json(&json!({
            "recipient": to.to_handle(),
            "text": text,
            "attachments": attachments,
        }));
        if !self.config.api_token.is_empty() {
            req = req.bearer_auth(&self.config.api_token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("iMessage bridge send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "iMessage bridge HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.api_token.is_empty() {
            let auth = req
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            if !ct_eq_str(auth, &self.config.api_token) {
                return Ok(WebhookResponse::unauthorized(
                    "Invalid iMessage bridge token",
                ));
            }
        }
        let payload = req.json_body()?;
        let sender = payload
            .get("sender")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let text = payload
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let reply = if !text.is_empty() {
            let session_id = format!("imessage:{sender}");
            let agent_req = build_agent_request(
                "imessage",
                &session_id,
                sender,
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
}
