//! Mattermost v4 channel: WebSocket `authentication_challenge` + `posted` event
//! dispatch, REST `POST /api/v4/posts`, and outgoing webhook token verification.
//!
//! Mirrors `plugins/channel/mattermost/`.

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
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, WebhookRequest, WebhookResponse,
};

/// Configuration for [`MattermostChannel`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MattermostConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub bot_user_id: String,
    #[serde(default)]
    pub webhook_token: String,
    #[serde(default)]
    pub bot_prefix: String,
}

/// Native async Mattermost v4 WebSocket + REST channel adapter.
pub struct MattermostChannel {
    config: MattermostConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for MattermostChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MattermostChannel")
            .field("url", &self.config.url)
            .finish_non_exhaustive()
    }
}

impl MattermostChannel {
    pub fn new(config: MattermostConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            health: RwLock::new(ChannelHealth::stopped("mattermost")),
        }
    }

    /// Derive Mattermost WebSocket URL (`/api/v4/websocket`) from `config.url`.
    pub fn websocket_url(&self) -> String {
        let base = self.config.url.trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.to_string()
        };
        format!("{ws_base}/api/v4/websocket")
    }

    /// Connect to Mattermost WebSocket, authenticate via `authentication_challenge`,
    /// and process `posted` events until closed.
    pub async fn run_ws_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("Mattermost WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();

        let auth = json!({
            "seq": 1,
            "action": "authentication_challenge",
            "data": { "token": self.config.bot_token }
        });
        write
            .send(WsMessage::Text(auth.to_string()))
            .await
            .map_err(|e| QwenPawError::Channel(format!("Mattermost WS auth send failed: {e}")))?;

        let mut handled = 0usize;
        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("Mattermost WS read error: {e}")))?;
            if let WsMessage::Text(text) = msg {
                let Ok(ev) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if ev.get("event").and_then(Value::as_str) != Some("posted") {
                    continue;
                }
                let post_str = ev
                    .pointer("/data/post")
                    .and_then(Value::as_str)
                    .unwrap_or("{}");
                let Ok(post) = serde_json::from_str::<Value>(post_str) else {
                    continue;
                };
                let user_id = post.get("user_id").and_then(Value::as_str).unwrap_or("");
                if !self.config.bot_user_id.is_empty() && user_id == self.config.bot_user_id {
                    continue;
                }
                let channel_id = post.get("channel_id").and_then(Value::as_str).unwrap_or("");
                let message = post
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if channel_id.is_empty() || message.is_empty() {
                    continue;
                }
                let root_id = post
                    .get("root_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| post.get("id").and_then(Value::as_str));

                let mut meta = BTreeMap::new();
                meta.insert("channel_id".to_string(), json!(channel_id));
                if let Some(rid) = root_id {
                    meta.insert("root_id".to_string(), json!(rid));
                }
                let session_id = format!("mattermost:{channel_id}");
                let req = build_agent_request(
                    "mattermost",
                    &session_id,
                    user_id,
                    vec![ContentBlock::text(message)],
                    meta.clone(),
                );
                if let Some(ref handler) = self.process {
                    let reply = extract_reply_text_from_events(&handler.process(req).await?);
                    if !reply.is_empty() {
                        let target = ChannelTarget::new("mattermost", channel_id, session_id);
                        let _ = self
                            .send(
                                &target,
                                &[ContentBlock::text(reply)],
                                &serde_json::to_value(meta).unwrap_or(Value::Null),
                            )
                            .await;
                    }
                }
                handled += 1;
            } else if let WsMessage::Close(_) = msg {
                break;
            }
        }
        Ok(handled)
    }
}

#[async_trait]
impl Channel for MattermostChannel {
    fn key(&self) -> &str {
        "mattermost"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "mattermost".to_string(),
            label: "Mattermost".to_string(),
            description: "Mattermost v4 WebSocket + REST posts channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec!["url".to_string(), "bot_token".to_string()],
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
        let channel_id = meta
            .get("channel_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let mut message = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            message = format!("{}{message}", self.config.bot_prefix);
        }
        let mut body = json!({
            "channel_id": channel_id,
            "message": message,
        });
        if let Some(root_id) = meta
            .get("root_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            body["root_id"] = json!(root_id);
        }

        let url = format!("{}/api/v4/posts", self.config.url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.bot_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Mattermost post failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Mattermost post HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let payload = req.json_body()?;
        if !self.config.webhook_token.is_empty() {
            let tok = payload.get("token").and_then(Value::as_str).unwrap_or("");
            if !ct_eq_str(tok, &self.config.webhook_token) {
                return Ok(WebhookResponse::unauthorized(
                    "Invalid Mattermost webhook token",
                ));
            }
        }
        let user_id = payload
            .get("user_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let channel_id = payload
            .get("channel_id")
            .and_then(Value::as_str)
            .unwrap_or(user_id);
        let text = payload
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let reply = if !text.is_empty() {
            let agent_req = build_agent_request(
                "mattermost",
                &format!("mattermost:{channel_id}"),
                user_id,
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
        Ok(WebhookResponse::ok_json(&json!({ "text": reply })))
    }
}
