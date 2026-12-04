//! QQ Bot channel: OpenAPI v2 token cache, Gateway WebSocket framing,
//! C2C/group REST sends, and callback webhook dispatch.
//!
//! Mirrors `plugins/channel/qq/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

use crate::base::{
    build_agent_request, build_http_client, extract_reply_text_from_events, hmac_sha256_hex,
    Channel, ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_API_BASE: &str = "https://api.sgroup.qq.com";
const DEFAULT_TOKEN_URL: &str = "https://bots.qq.com/app/getAppAccessToken";

/// Configuration for [`QqChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QqConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_token_url")]
    pub token_url: String,
}

fn default_api_base() -> String {
    DEFAULT_API_BASE.to_string()
}
fn default_token_url() -> String {
    DEFAULT_TOKEN_URL.to_string()
}

impl Default for QqConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: String::new(),
            client_secret: String::new(),
            bot_prefix: String::new(),
            api_base: default_api_base(),
            token_url: default_token_url(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedQqToken {
    token: String,
    expires_at: Instant,
}

/// Native async QQ Bot OpenAPI v2 adapter.
pub struct QqChannel {
    config: QqConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    token_cache: Mutex<Option<CachedQqToken>>,
    msg_seq: AtomicI64,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for QqChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QqChannel")
            .field("app_id", &self.config.app_id)
            .finish_non_exhaustive()
    }
}

impl QqChannel {
    pub fn new(config: QqConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            token_cache: Mutex::new(None),
            msg_seq: AtomicI64::new(1),
            health: RwLock::new(ChannelHealth::stopped("qq")),
        }
    }

    /// Fetch and cache an OpenAPI v2 App Access Token.
    pub async fn get_access_token(&self) -> Result<String> {
        {
            let guard = self.token_cache.lock().await;
            if let Some(ref c) = *guard {
                if Instant::now() < c.expires_at {
                    return Ok(c.token.clone());
                }
            }
        }
        let resp = self
            .http
            .post(&self.config.token_url)
            .json(&json!({
                "appId": self.config.app_id,
                "clientSecret": self.config.client_secret,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("QQ token request failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("QQ token parse failed: {e}")))?;
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("QQ access_token missing".to_string()))?
            .to_string();
        let ttl = body
            .get("expires_in")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(7200)
            .saturating_sub(120);

        let mut guard = self.token_cache.lock().await;
        *guard = Some(CachedQqToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl.max(30)),
        });
        Ok(token)
    }

    /// Fetch Gateway WS URL via `GET /gateway`.
    pub async fn fetch_gateway_url(&self) -> Result<String> {
        let token = self.get_access_token().await?;
        let url = format!("{}/gateway", self.config.api_base.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .header("Authorization", format!("QQBot {token}"))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("QQ gateway fetch failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("QQ gateway parse failed: {e}")))?;
        body.get("url")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| QwenPawError::Channel("QQ gateway url missing".to_string()))
    }
}

#[async_trait]
impl Channel for QqChannel {
    fn key(&self) -> &str {
        "qq"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "qq".to_string(),
            label: "QQ Bot".to_string(),
            description: "QQ Bot Gateway WS + OpenAPI v2 channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
            supports_streaming: false,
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

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let token = self.get_access_token().await?;
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }
        let is_group = meta
            .get("chat_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "group");
        let path = if is_group {
            format!("/v2/groups/{}/messages", to.to_handle())
        } else {
            format!("/v2/users/{}/messages", to.to_handle())
        };
        let url = format!("{}{path}", self.config.api_base.trim_end_matches('/'));
        let seq = self.msg_seq.fetch_add(1, Ordering::SeqCst);
        let mut body = json!({
            "content": text,
            "msg_type": 0,
            "msg_seq": seq,
        });
        if let Some(mid) = meta.get("msg_id").and_then(Value::as_str) {
            body["msg_id"] = json!(mid);
        }

        let resp = self
            .http
            .post(&url)
            .header("Authorization", format!("QQBot {token}"))
            .json(&body)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("QQ send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "QQ send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        let payload = req.json_body()?;
        let op = payload.get("op").and_then(Value::as_i64).unwrap_or(-1);
        if op == 13 {
            // QQ Webhook validation challenge
            let plain_token = payload
                .pointer("/d/plain_token")
                .and_then(Value::as_str)
                .unwrap_or("");
            let event_ts = payload
                .pointer("/d/event_ts")
                .and_then(Value::as_str)
                .unwrap_or("");
            let msg = format!("{event_ts}{plain_token}");
            let sig = hmac_sha256_hex(self.config.client_secret.as_bytes(), msg.as_bytes());
            return Ok(WebhookResponse::ok_json(&json!({
                "plain_token": plain_token,
                "signature": sig,
            })));
        }

        if op == 0 {
            let t = payload.get("t").and_then(Value::as_str).unwrap_or("");
            let d = payload.get("d").unwrap_or(&Value::Null);
            let content = d
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let sender = d
                .pointer("/author/user_openid")
                .or_else(|| d.pointer("/author/member_openid"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let group_id = d.get("group_openid").and_then(Value::as_str);
            let target_id = group_id.unwrap_or(sender);

            if !content.is_empty() {
                let mut meta = BTreeMap::new();
                if group_id.is_some() || t.contains("GROUP") {
                    meta.insert("chat_type".to_string(), json!("group"));
                }
                if let Some(mid) = d.get("id").and_then(Value::as_str) {
                    meta.insert("msg_id".to_string(), json!(mid));
                }
                let session_id = format!("qq:{target_id}");
                let agent_req = build_agent_request(
                    "qq",
                    &session_id,
                    sender,
                    vec![ContentBlock::text(content)],
                    meta.clone(),
                );
                if let Some(ref handler) = self.process {
                    let reply = extract_reply_text_from_events(&handler.process(agent_req).await?);
                    if !reply.is_empty() {
                        let target = ChannelTarget::new("qq", target_id, session_id);
                        let _ = self
                            .send(
                                &target,
                                &[ContentBlock::text(reply)],
                                &serde_json::to_value(meta).unwrap_or(Value::Null),
                            )
                            .await;
                    }
                }
            }
        }
        Ok(WebhookResponse::ok_json(&json!({ "op": 12 })))
    }
}
