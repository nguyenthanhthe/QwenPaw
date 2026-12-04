//! Huawei Xiaoyi A2A JSON-RPC 2.0 WebSocket/webhook channel adapter.
//!
//! Mirrors `plugins/channel/xiaoyi/`.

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
    hmac_sha256_base64, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus,
    ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_WS_URL: &str = "wss://hag.cloud.huawei.com/openclaw/v1/ws/link";

/// Configuration for [`XiaoyiChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XiaoyiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub ak: String,
    #[serde(default)]
    pub sk: String,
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

impl Default for XiaoyiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            agent_id: String::new(),
            ak: String::new(),
            sk: String::new(),
            ws_url: default_ws_url(),
            api_base: String::new(),
            bot_prefix: String::new(),
        }
    }
}

/// Native async Huawei Xiaoyi A2A JSON-RPC 2.0 channel adapter.
pub struct XiaoyiChannel {
    config: XiaoyiConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for XiaoyiChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XiaoyiChannel")
            .field("agent_id", &self.config.agent_id)
            .finish_non_exhaustive()
    }
}

impl XiaoyiChannel {
    pub fn new(config: XiaoyiConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            health: RwLock::new(ChannelHealth::stopped("xiaoyi")),
        }
    }

    /// Compute Xiaoyi HMAC-SHA256 Base64 signature over timestamp string.
    pub fn compute_signature(sk: &str, ts: &str) -> String {
        hmac_sha256_base64(sk.as_bytes(), ts.as_bytes())
    }

    /// Handle one Xiaoyi A2A JSON-RPC 2.0 envelope and return a JSON-RPC reply envelope.
    pub async fn handle_a2a_frame(&self, raw: &str) -> Result<Option<String>> {
        let frame: Value = serde_json::from_str(raw)?;
        let msg_type = frame.get("msgType").and_then(Value::as_str).unwrap_or("");
        if msg_type == "heartbeat" {
            return Ok(Some(
                json!({ "msgType": "heartbeat_ack", "agentId": self.config.agent_id }).to_string(),
            ));
        }

        let rpc_id = frame.get("id").cloned().unwrap_or_else(|| json!("1"));
        let session_id = frame
            .pointer("/params/sessionId")
            .or_else(|| frame.get("sessionId"))
            .and_then(Value::as_str)
            .unwrap_or("default");
        let text = frame
            .pointer("/params/message/parts/0/text")
            .or_else(|| frame.pointer("/params/text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if text.is_empty() {
            return Ok(None);
        }

        let req = build_agent_request(
            "xiaoyi",
            &format!("xiaoyi:{session_id}"),
            session_id,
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
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "sessionId": session_id,
                    "status": { "state": "completed" },
                    "message": {
                        "role": "agent",
                        "parts": [{ "type": "text", "text": reply }]
                    }
                }
            })
            .to_string(),
        ))
    }

    /// Connect to Xiaoyi WebSocket endpoint and process A2A frames until closed.
    pub async fn run_ws_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("Xiaoyi WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();
        let mut count = 0usize;
        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("Xiaoyi WS read error: {e}")))?;
            match msg {
                WsMessage::Text(text) => {
                    count += 1;
                    if let Some(reply) = self.handle_a2a_frame(&text).await? {
                        write.send(WsMessage::Text(reply)).await.map_err(|e| {
                            QwenPawError::Channel(format!("Xiaoyi WS write error: {e}"))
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
impl Channel for XiaoyiChannel {
    fn key(&self) -> &str {
        "xiaoyi"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "xiaoyi".to_string(),
            label: "Huawei Xiaoyi".to_string(),
            description: "Huawei Xiaoyi A2A JSON-RPC 2.0 WebSocket/webhook channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["agent_id".to_string()],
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
                "Xiaoyi api_base not configured for REST send".to_string(),
            ));
        }
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let ts = Utc::now().timestamp_millis().to_string();
        let sig = Self::compute_signature(&self.config.sk, &ts);
        let url = format!("{}/a2a/reply", self.config.api_base.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .header("x-access-key", &self.config.ak)
            .header("x-ts", &ts)
            .header("x-signature", sig)
            .json(&json!({
                "agentId": self.config.agent_id,
                "sessionId": to.to_handle(),
                "parts": [{ "type": "text", "text": text }]
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Xiaoyi REST send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Xiaoyi REST send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.sk.is_empty() {
            if let Some(sig) = req.header("x-signature") {
                let ts = req.header("x-ts").unwrap_or("");
                let expected = Self::compute_signature(&self.config.sk, ts);
                if !ct_eq_str(sig.trim(), &expected) {
                    return Ok(WebhookResponse::unauthorized("Invalid Xiaoyi signature"));
                }
            }
        }
        let raw = req.body_str();
        match self.handle_a2a_frame(&raw).await? {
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
