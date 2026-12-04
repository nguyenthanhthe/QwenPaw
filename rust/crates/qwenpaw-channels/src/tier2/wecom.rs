//! WeCom (Enterprise WeChat) AI Bot channel: access token cache, REST message
//! send, SHA-1 callback signature verification, and QR auth status tracking.
//!
//! Mirrors `plugins/channel/wecom/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::sync::{Mutex, RwLock};

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, QrStatus, WebhookRequest, WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://qyapi.weixin.qq.com";

/// Configuration for [`WeComChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeComConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bot_id: String,
    #[serde(default)]
    pub corp_id: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub agent_id: u64,
    #[serde(default)]
    pub callback_token: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}

impl Default for WeComConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_id: String::new(),
            corp_id: String::new(),
            secret: String::new(),
            agent_id: 0,
            callback_token: String::new(),
            bot_prefix: String::new(),
            api_base: default_api_base(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedWeComToken {
    token: String,
    expires_at: Instant,
}

/// Native async WeCom channel adapter.
pub struct WeComChannel {
    config: WeComConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    token_cache: Mutex<Option<CachedWeComToken>>,
    qr_state: RwLock<QrStatus>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for WeComChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WeComChannel")
            .field("bot_id", &self.config.bot_id)
            .finish_non_exhaustive()
    }
}

impl WeComChannel {
    pub fn new(config: WeComConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            token_cache: Mutex::new(None),
            qr_state: RwLock::new(QrStatus::idle()),
            health: RwLock::new(ChannelHealth::stopped("wecom")),
        }
    }

    /// Compute WeCom callback SHA-1 signature (`sha1(sort([token, timestamp, nonce, msg]).join(""))`).
    pub fn compute_callback_signature(
        token: &str,
        timestamp: &str,
        nonce: &str,
        encrypted_or_echostr: &str,
    ) -> String {
        let mut parts = [token, timestamp, nonce, encrypted_or_echostr];
        parts.sort_unstable();
        let joined = parts.concat();
        hex::encode(Sha1::digest(joined.as_bytes()))
    }

    /// Fetch and cache a WeCom access token via `GET /cgi-bin/gettoken`.
    pub async fn get_access_token(&self) -> Result<String> {
        {
            let guard = self.token_cache.lock().await;
            if let Some(ref c) = *guard {
                if Instant::now() < c.expires_at {
                    return Ok(c.token.clone());
                }
            }
        }
        let url = format!(
            "{}/cgi-bin/gettoken?corpid={}&corpsecret={}",
            self.config.api_base.trim_end_matches('/'),
            self.config.corp_id,
            self.config.secret
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeCom gettoken failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeCom gettoken parse failed: {e}")))?;
        let errcode = body.get("errcode").and_then(Value::as_i64).unwrap_or(0);
        if errcode != 0 {
            return Err(QwenPawError::Channel(format!(
                "WeCom gettoken errcode={errcode}"
            )));
        }
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("WeCom access_token missing".to_string()))?
            .to_string();
        let ttl = body
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(7200)
            .saturating_sub(120);

        let mut guard = self.token_cache.lock().await;
        *guard = Some(CachedWeComToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl.max(30)),
        });
        Ok(token)
    }
}

#[async_trait]
impl Channel for WeComChannel {
    fn key(&self) -> &str {
        "wecom"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "wecom".to_string(),
            label: "WeCom".to_string(),
            description: "WeCom AI Bot WebSocket + REST callback channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
            supports_streaming: true,
            identity_fields: vec!["bot_id".to_string()],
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
        let token = self.get_access_token().await?;
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let url = format!(
            "{}/cgi-bin/message/send?access_token={token}",
            self.config.api_base.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "touser": to.to_handle(),
                "msgtype": "markdown",
                "agentid": self.config.agent_id,
                "markdown": { "content": text },
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("WeCom send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "WeCom send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if req.method.eq_ignore_ascii_case("GET") {
            let sig = req
                .query
                .get("msg_signature")
                .map(String::as_str)
                .unwrap_or("");
            let ts = req.query.get("timestamp").map(String::as_str).unwrap_or("");
            let nonce = req.query.get("nonce").map(String::as_str).unwrap_or("");
            let echostr = req.query.get("echostr").map(String::as_str).unwrap_or("");
            if !self.config.callback_token.is_empty() {
                let expected = Self::compute_callback_signature(
                    &self.config.callback_token,
                    ts,
                    nonce,
                    echostr,
                );
                if !ct_eq_str(sig, &expected) {
                    return Ok(WebhookResponse::unauthorized("Invalid WeCom signature"));
                }
            }
            return Ok(WebhookResponse::ok_text(echostr));
        }

        let payload = req.json_body()?;
        let sender = payload
            .get("from_user")
            .or_else(|| payload.pointer("/from/userid"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let text = payload
            .pointer("/text/content")
            .or_else(|| payload.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if !text.is_empty() {
            let session_id = format!("wecom:{sender}");
            let agent_req = build_agent_request(
                "wecom",
                &session_id,
                sender,
                vec![ContentBlock::text(text)],
                BTreeMap::new(),
            );
            if let Some(ref handler) = self.process {
                let reply = extract_reply_text_from_events(&handler.process(agent_req).await?);
                if !reply.is_empty() {
                    return Ok(WebhookResponse::ok_json(&json!({
                        "msgtype": "markdown",
                        "markdown": { "content": reply }
                    })));
                }
            }
        }
        Ok(WebhookResponse::ok_json(
            &json!({ "errcode": 0, "errmsg": "ok" }),
        ))
    }

    async fn qr_status(&self) -> Result<QrStatus> {
        Ok(self.qr_state.read().await.clone())
    }
}
