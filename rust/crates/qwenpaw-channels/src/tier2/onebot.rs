//! OneBot v11 channel: HTTP/WebSocket action API (`send_private_msg`,
//! `send_group_msg`), CQ-segment array codec, and HMAC-SHA1 event webhook.
//!
//! Mirrors `plugins/channel/onebot/`.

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
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events,
    hmac_sha1_hex, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus,
    ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

/// Configuration for [`OneBotChannel`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OneBotConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub api_base: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub webhook_secret: String,
    #[serde(default)]
    pub bot_prefix: String,
}

/// Encode [`ContentBlock`]s into OneBot v11 message segment array JSON.
pub fn content_blocks_to_onebot_segments(blocks: &[ContentBlock]) -> Vec<Value> {
    let mut segments = Vec::new();
    for b in blocks {
        match b {
            ContentBlock::Text(t) if !t.text.is_empty() => {
                segments.push(json!({ "type": "text", "data": { "text": t.text } }));
            }
            ContentBlock::Image(i) => {
                if let Some(ref url) = i.image_url {
                    segments.push(json!({ "type": "image", "data": { "file": url } }));
                }
            }
            ContentBlock::Audio(a) => {
                if let Some(ref data) = a.data {
                    segments.push(json!({ "type": "record", "data": { "file": data } }));
                }
            }
            ContentBlock::Video(v) => {
                if let Some(ref url) = v.video_url {
                    segments.push(json!({ "type": "video", "data": { "file": url } }));
                }
            }
            _ => {}
        }
    }
    segments
}

/// Extract plain text from OneBot v11 `message` (either string or segment array).
pub fn decode_onebot_message_text(message_val: &Value) -> String {
    match message_val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|seg| {
                if seg.get("type").and_then(Value::as_str) == Some("text") {
                    seg.pointer("/data/text")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// Native async OneBot v11 adapter.
pub struct OneBotChannel {
    config: OneBotConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for OneBotChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneBotChannel")
            .field("api_base", &self.config.api_base)
            .finish_non_exhaustive()
    }
}

impl OneBotChannel {
    pub fn new(config: OneBotConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::plain_text(),
            health: RwLock::new(ChannelHealth::stopped("onebot")),
        }
    }

    /// Verify OneBot v11 `X-Signature: sha1=<hex>` header in constant time.
    pub fn verify_webhook_signature(&self, sig_header: &str, body: &[u8]) -> bool {
        if self.config.webhook_secret.is_empty() {
            return true;
        }
        let expected = format!(
            "sha1={}",
            hmac_sha1_hex(self.config.webhook_secret.as_bytes(), body)
        );
        ct_eq_str(sig_header.trim(), &expected)
    }

    /// Build a OneBot v11 WebSocket JSON action frame (`{"action": ..., "params": ..., "echo": ...}`).
    pub fn build_ws_action_frame(action: &str, params: Value, echo: &str) -> Value {
        json!({
            "action": action,
            "params": params,
            "echo": echo,
        })
    }
}

#[async_trait]
impl Channel for OneBotChannel {
    fn key(&self) -> &str {
        "onebot"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "onebot".to_string(),
            label: "OneBot v11".to_string(),
            description: "OneBot v11 WebSocket/HTTP CQ-segment adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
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

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let mut segments = content_blocks_to_onebot_segments(content);
        if segments.is_empty() {
            let text = self.renderer.render_plain_text(content);
            if !text.is_empty() {
                segments.push(json!({ "type": "text", "data": { "text": text } }));
            }
        }
        if !self.config.bot_prefix.is_empty() {
            segments.insert(
                0,
                json!({ "type": "text", "data": { "text": self.config.bot_prefix } }),
            );
        }

        let is_group = meta
            .get("message_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "group");
        let target_id = to.to_handle();
        let numeric_id = target_id.parse::<i64>().ok();

        let (action, body) = if is_group {
            (
                "send_group_msg",
                json!({
                    "group_id": numeric_id.map(Value::from).unwrap_or_else(|| json!(target_id)),
                    "message": segments,
                }),
            )
        } else {
            (
                "send_private_msg",
                json!({
                    "user_id": numeric_id.map(Value::from).unwrap_or_else(|| json!(target_id)),
                    "message": segments,
                }),
            )
        };

        let url = format!("{}/{action}", self.config.api_base.trim_end_matches('/'));
        let mut req = self.http.post(&url).json(&body);
        if !self.config.access_token.is_empty() {
            req = req.bearer_auth(&self.config.access_token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("OneBot {action} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "OneBot {action} HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.webhook_secret.is_empty() {
            let sig = req.header("x-signature").unwrap_or("");
            if !self.verify_webhook_signature(sig, &req.body) {
                return Ok(WebhookResponse::unauthorized("Invalid OneBot signature"));
            }
        }
        let payload = req.json_body()?;
        if payload.get("post_type").and_then(Value::as_str) != Some("message") {
            return Ok(WebhookResponse::ok_json(&json!({})));
        }
        let msg_type = payload
            .get("message_type")
            .and_then(Value::as_str)
            .unwrap_or("private");
        let user_id = payload
            .get("user_id")
            .map(|v| v.to_string().trim_matches('"').to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let group_id = payload
            .get("group_id")
            .map(|v| v.to_string().trim_matches('"').to_string());
        let text = payload
            .get("message")
            .map(decode_onebot_message_text)
            .unwrap_or_default()
            .trim()
            .to_string();

        let reply = if !text.is_empty() {
            let target_id = group_id.clone().unwrap_or_else(|| user_id.clone());
            let mut meta = BTreeMap::new();
            meta.insert("message_type".to_string(), json!(msg_type));
            let agent_req = build_agent_request(
                "onebot",
                &format!("onebot:{target_id}"),
                &user_id,
                vec![ContentBlock::text(text)],
                meta,
            );
            match &self.process {
                Some(h) => extract_reply_text_from_events(&h.process(agent_req).await?),
                None => String::new(),
            }
        } else {
            String::new()
        };

        if reply.is_empty() {
            Ok(WebhookResponse::ok_json(&json!({})))
        } else {
            Ok(WebhookResponse::ok_json(&json!({ "reply": reply })))
        }
    }
}
