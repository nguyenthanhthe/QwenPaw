//! DingTalk channel: OAuth2 token cache, DingTalk Stream WebSocket client,
//! OpenAPI REST (`oToMessages/batchSend`, `groupMessages/send`, `sessionWebhook`),
//! and HMAC-SHA256 callback signature verification.
//!
//! Mirrors `plugins/channel/dingtalk/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    hmac_sha256_base64, Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus,
    ChannelTarget, ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://api.dingtalk.com";
const DEFAULT_OAPI_BASE: &str = "https://oapi.dingtalk.com";
const DINGTALK_STREAM_TOPIC: &str = "/v1.0/im/bot/messages/get";

/// Configuration for [`DingTalkChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DingTalkConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub robot_code: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_oapi_base")]
    pub oapi_base: String,
    /// Optional direct Stream WebSocket URL override (for tests or proxies).
    #[serde(default)]
    pub stream_ws_url: Option<String>,
    /// Whether `start()` spawns the live Stream WS loop.
    #[serde(default)]
    pub connect_stream: bool,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}
fn default_oapi_base() -> String {
    DEFAULT_OAPI_BASE.to_string()
}

impl Default for DingTalkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            client_secret: String::new(),
            robot_code: String::new(),
            bot_prefix: String::new(),
            api_base: default_api_base(),
            oapi_base: default_oapi_base(),
            stream_ws_url: None,
            connect_stream: false,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

/// Native async DingTalk channel adapter.
pub struct DingTalkChannel {
    config: DingTalkConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    token_cache: Mutex<Option<CachedToken>>,
    health: Arc<RwLock<ChannelHealth>>,
    ws_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for DingTalkChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DingTalkChannel")
            .field("client_id", &self.config.client_id)
            .finish_non_exhaustive()
    }
}

impl DingTalkChannel {
    pub fn new(config: DingTalkConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            token_cache: Mutex::new(None),
            health: Arc::new(RwLock::new(ChannelHealth::stopped("dingtalk"))),
            ws_task: Mutex::new(None),
        }
    }

    /// Compute DingTalk webhook HMAC-SHA256 signature (`base64(hmac(secret, "{timestamp}\n{secret}"))`).
    pub fn compute_webhook_sign(secret: &str, timestamp: &str) -> String {
        let string_to_sign = format!("{timestamp}\n{secret}");
        hmac_sha256_base64(secret.as_bytes(), string_to_sign.as_bytes())
    }

    /// Verify DingTalk robot callback `timestamp` + `sign` headers in constant time.
    pub fn verify_webhook_sign(&self, timestamp: &str, sign: &str) -> bool {
        if self.config.client_secret.is_empty() {
            return true;
        }
        let expected = Self::compute_webhook_sign(&self.config.client_secret, timestamp);
        ct_eq_str(sign.trim(), &expected)
    }

    /// Acquire and cache an OAuth2 access token via `POST /v1.0/oauth2/accessToken`.
    pub async fn get_access_token(&self) -> Result<String> {
        {
            let guard = self.token_cache.lock().await;
            if let Some(ref cached) = *guard {
                if Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }

        let url = format!(
            "{}/v1.0/oauth2/accessToken",
            self.config.api_base.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "appKey": self.config.client_id,
                "appSecret": self.config.client_secret,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("DingTalk token request failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "DingTalk token HTTP {}",
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("DingTalk token JSON parse failed: {e}")))?;
        let token = body
            .get("accessToken")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("DingTalk accessToken missing".to_string()))?
            .to_string();
        let expire_in = body
            .get("expireIn")
            .and_then(Value::as_u64)
            .unwrap_or(7200)
            .saturating_sub(120);

        let mut guard = self.token_cache.lock().await;
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(expire_in.max(30)),
        });
        Ok(token)
    }

    /// Request a Stream WebSocket endpoint + ticket via `POST /v1.0/gateway/connections/open`.
    pub async fn open_stream_connection(&self) -> Result<String> {
        if let Some(ref explicit) = self.config.stream_ws_url {
            return Ok(explicit.clone());
        }
        let url = format!(
            "{}/v1.0/gateway/connections/open",
            self.config.api_base.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "clientId": self.config.client_id,
                "clientSecret": self.config.client_secret,
                "subscriptions": [{
                    "type": "CALLBACK",
                    "topic": DINGTALK_STREAM_TOPIC,
                }],
                "ua": "qwenpaw-rust/0.1",
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("DingTalk stream open failed: {e}")))?;

        let body: Value = resp.json().await.map_err(|e| {
            QwenPawError::Channel(format!("DingTalk stream open parse failed: {e}"))
        })?;
        let endpoint = body
            .get("endpoint")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("DingTalk stream endpoint missing".to_string()))?;
        let ticket = body
            .get("ticket")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if ticket.is_empty() {
            Ok(endpoint.to_string())
        } else {
            Ok(format!("{endpoint}?ticket={ticket}"))
        }
    }

    /// Handle one DingTalk Stream WebSocket JSON frame and return an optional ACK JSON frame.
    pub async fn handle_stream_frame(&self, raw: &str) -> Result<Option<String>> {
        let frame: Value = serde_json::from_str(raw)?;
        let msg_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
        let message_id = frame
            .pointer("/headers/messageId")
            .and_then(Value::as_str)
            .unwrap_or("");

        if msg_type == "SYSTEM" {
            let topic = frame
                .pointer("/headers/topic")
                .and_then(Value::as_str)
                .unwrap_or("");
            if topic == "ping" {
                let opaque = frame.get("data").and_then(Value::as_str).unwrap_or("{}");
                let ack = json!({
                    "code": 200,
                    "headers": {
                        "contentType": "application/json",
                        "messageId": message_id,
                    },
                    "message": "OK",
                    "data": opaque,
                });
                return Ok(Some(ack.to_string()));
            }
            return Ok(None);
        }

        if msg_type == "CALLBACK" {
            let data_str = frame.get("data").and_then(Value::as_str).unwrap_or("{}");
            if let Ok(payload) = serde_json::from_str::<Value>(data_str) {
                let _ = self.dispatch_inbound_payload(&payload).await;
            }
            let ack = json!({
                "code": 200,
                "headers": {
                    "contentType": "application/json",
                    "messageId": message_id,
                },
                "message": "OK",
                "data": "{\"status\":\"SUCCESS\"}",
            });
            return Ok(Some(ack.to_string()));
        }

        Ok(None)
    }

    async fn dispatch_inbound_payload(&self, payload: &Value) -> Result<String> {
        let sender_id = payload
            .get("senderStaffId")
            .or_else(|| payload.get("senderId"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let conv_id = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .unwrap_or(sender_id);
        let text = payload
            .pointer("/text/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if text.is_empty() {
            return Ok(String::new());
        }

        let mut meta = BTreeMap::new();
        meta.insert("conversation_id".to_string(), json!(conv_id));
        if let Some(wh) = payload.get("sessionWebhook").and_then(Value::as_str) {
            meta.insert("session_webhook".to_string(), json!(wh));
        }

        let session_id = format!("dingtalk:{conv_id}");
        let req = build_agent_request(
            "dingtalk",
            &session_id,
            sender_id,
            vec![ContentBlock::text(text)],
            meta.clone(),
        );
        let reply = match &self.process {
            Some(handler) => extract_reply_text_from_events(&handler.process(req).await?),
            None => String::new(),
        };

        if !reply.is_empty() {
            if let Some(wh) = payload.get("sessionWebhook").and_then(Value::as_str) {
                let target = ChannelTarget::new("dingtalk", sender_id, session_id);
                let _ = self
                    .send(
                        &target,
                        &[ContentBlock::text(reply.clone())],
                        &json!({ "session_webhook": wh }),
                    )
                    .await;
            }
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(reply)
    }

    /// Connect to a DingTalk Stream WebSocket URL and process frames until closed.
    pub async fn run_stream_once(&self, ws_url: &str) -> Result<usize> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::Channel(format!("DingTalk WS connect failed: {e}")))?;
        let (mut write, mut read) = ws_stream.split();
        let mut processed = 0usize;

        while let Some(frame_res) = read.next().await {
            let msg = frame_res
                .map_err(|e| QwenPawError::Channel(format!("DingTalk WS read error: {e}")))?;
            match msg {
                WsMessage::Text(text) => {
                    processed += 1;
                    if let Some(ack) = self.handle_stream_frame(&text).await? {
                        write.send(WsMessage::Text(ack)).await.map_err(|e| {
                            QwenPawError::Channel(format!("DingTalk WS send error: {e}"))
                        })?;
                    }
                }
                WsMessage::Ping(data) => {
                    let _ = write.send(WsMessage::Pong(data)).await;
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Ok(processed)
    }
}

#[async_trait]
impl Channel for DingTalkChannel {
    fn key(&self) -> &str {
        "dingtalk"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "dingtalk".to_string(),
            label: "DingTalk".to_string(),
            description: "DingTalk Stream WebSocket + OpenAPI REST channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["client_id".to_string()],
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
        if self.config.connect_stream {
            let ws_url = self.open_stream_connection().await?;
            let health = self.health.clone();
            let http = self.http.clone();
            let config = self.config.clone();
            let process = self.process.clone();
            let handle = tokio::spawn(async move {
                let runner = DingTalkChannel {
                    config,
                    http,
                    process,
                    renderer: ChannelRenderer::default(),
                    token_cache: Mutex::new(None),
                    health: health.clone(),
                    ws_task: Mutex::new(None),
                };
                if let Err(err) = runner.run_stream_once(&ws_url).await {
                    let mut h = health.write().await;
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
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }

        // Direct sessionWebhook reply when available (preferred in DingTalk bots)
        if let Some(webhook_url) = meta
            .get("session_webhook")
            .and_then(Value::as_str)
            .or_else(|| to.meta.get("session_webhook").and_then(Value::as_str))
        {
            let resp = self
                .http
                .post(webhook_url)
                .json(&json!({
                    "msgtype": "markdown",
                    "markdown": {
                        "title": "QwenPaw",
                        "text": text,
                    }
                }))
                .send()
                .await
                .map_err(|e| QwenPawError::Channel(format!("DingTalk webhook send failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(QwenPawError::Channel(format!(
                    "DingTalk sessionWebhook HTTP {}",
                    resp.status()
                )));
            }
            return Ok(());
        }

        let token = self.get_access_token().await?;
        let robot_code = if self.config.robot_code.is_empty() {
            &self.config.client_id
        } else {
            &self.config.robot_code
        };
        let is_group = meta
            .get("conversation_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "2" || t == "group");

        let (url, body) = if is_group {
            (
                format!(
                    "{}/v1.0/robot/groupMessages/send",
                    self.config.api_base.trim_end_matches('/')
                ),
                json!({
                    "msgParam": json!({ "title": "QwenPaw", "text": text }).to_string(),
                    "msgKey": "sampleMarkdown",
                    "openConversationId": to.to_handle(),
                    "robotCode": robot_code,
                }),
            )
        } else {
            (
                format!(
                    "{}/v1.0/robot/oToMessages/batchSend",
                    self.config.api_base.trim_end_matches('/')
                ),
                json!({
                    "robotCode": robot_code,
                    "userIds": [to.to_handle()],
                    "msgKey": "sampleMarkdown",
                    "msgParam": json!({ "title": "QwenPaw", "text": text }).to_string(),
                }),
            )
        };

        let resp = self
            .http
            .post(&url)
            .header("x-acs-dingtalk-access-token", token)
            .json(&body)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("DingTalk REST send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "DingTalk REST send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.client_secret.is_empty() {
            let ts = req.header("timestamp").unwrap_or("");
            let sign = req.header("sign").unwrap_or("");
            if !self.verify_webhook_sign(ts, sign) {
                return Ok(WebhookResponse::unauthorized("Invalid DingTalk signature"));
            }
        }
        let payload = req.json_body()?;
        let reply = self.dispatch_inbound_payload(&payload).await?;
        Ok(WebhookResponse::ok_json(&json!({
            "msgtype": "markdown",
            "markdown": { "title": "QwenPaw", "text": reply }
        })))
    }
}
