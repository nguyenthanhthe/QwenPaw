//! Feishu / Lark channel: tenant access token cache, interactive schema-2.0
//! markdown card REST send, URL-verification & SHA-256 event webhook handling,
//! and WebSocket endpoint bootstrap.
//!
//! Mirrors `plugins/channel/feishu/`.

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
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::base::{
    build_agent_request, build_http_client, ct_eq_str, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, WebhookRequest, WebhookResponse,
};

const FEISHU_API_BASE: &str = "https://open.feishu.cn";
const LARK_API_BASE: &str = "https://open.larksuite.com";

/// Configuration for [`FeishuChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeishuConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_secret: String,
    #[serde(default)]
    pub encrypt_key: String,
    #[serde(default)]
    pub verification_token: String,
    /// `"feishu"` or `"lark"`.
    #[serde(default = "default_domain")]
    pub domain: String,
    /// Optional explicit API base URL override (for testing/private deployments).
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_true")]
    pub use_interactive_cards: bool,
}

fn default_domain() -> String {
    "feishu".to_string()
}
fn default_true() -> bool {
    true
}

impl Default for FeishuConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: String::new(),
            app_secret: String::new(),
            encrypt_key: String::new(),
            verification_token: String::new(),
            domain: default_domain(),
            api_base: None,
            bot_prefix: String::new(),
            use_interactive_cards: true,
        }
    }
}

impl FeishuConfig {
    pub fn resolved_api_base(&self) -> String {
        if let Some(ref custom) = self.api_base {
            return custom.trim_end_matches('/').to_string();
        }
        if self.domain.eq_ignore_ascii_case("lark") {
            LARK_API_BASE.to_string()
        } else {
            FEISHU_API_BASE.to_string()
        }
    }
}

#[derive(Debug, Clone)]
struct CachedTenantToken {
    token: String,
    expires_at: Instant,
}

/// Native async Feishu / Lark channel adapter.
pub struct FeishuChannel {
    config: FeishuConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    token_cache: Mutex<Option<CachedTenantToken>>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for FeishuChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeishuChannel")
            .field("app_id", &self.config.app_id)
            .field("domain", &self.config.domain)
            .finish_non_exhaustive()
    }
}

impl FeishuChannel {
    pub fn new(config: FeishuConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            token_cache: Mutex::new(None),
            health: RwLock::new(ChannelHealth::stopped("feishu")),
        }
    }

    /// Compute Feishu event webhook SHA-256 signature:
    /// `hex(sha256(timestamp + nonce + encrypt_key + raw_body))`.
    pub fn compute_event_signature(
        timestamp: &str,
        nonce: &str,
        encrypt_key: &str,
        body: &[u8],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(timestamp.as_bytes());
        hasher.update(nonce.as_bytes());
        hasher.update(encrypt_key.as_bytes());
        hasher.update(body);
        hex::encode(hasher.finalize())
    }

    /// Build a Feishu interactive schema 2.0 markdown card JSON payload.
    pub fn build_markdown_card(markdown: &str, title: Option<&str>) -> Value {
        let mut card = json!({
            "schema": "2.0",
            "config": { "wide_screen_mode": true },
            "body": {
                "elements": [
                    { "tag": "markdown", "content": markdown }
                ]
            }
        });
        if let Some(t) = title {
            card["header"] = json!({
                "title": { "tag": "plain_text", "content": t },
                "template": "blue"
            });
        }
        card
    }

    /// Acquire and cache a tenant access token via `/open-apis/auth/v3/tenant_access_token/internal`.
    pub async fn get_tenant_access_token(&self) -> Result<String> {
        {
            let guard = self.token_cache.lock().await;
            if let Some(ref cached) = *guard {
                if Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }

        let url = format!(
            "{}/open-apis/auth/v3/tenant_access_token/internal",
            self.config.resolved_api_base()
        );
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "app_id": self.config.app_id,
                "app_secret": self.config.app_secret,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Feishu token request failed: {e}")))?;

        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Feishu token parse failed: {e}")))?;
        let code = body.get("code").and_then(Value::as_i64).unwrap_or(-1);
        if code != 0 {
            return Err(QwenPawError::Channel(format!(
                "Feishu tenant token error code={code}: {}",
                body.get("msg").and_then(Value::as_str).unwrap_or("unknown")
            )));
        }
        let token = body
            .get("tenant_access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("Feishu tenant_access_token missing".to_string()))?
            .to_string();
        let expire = body
            .get("expire")
            .and_then(Value::as_u64)
            .unwrap_or(7200)
            .saturating_sub(120);

        let mut guard = self.token_cache.lock().await;
        *guard = Some(CachedTenantToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(expire.max(30)),
        });
        Ok(token)
    }

    /// Pull a Feishu long-connection WebSocket endpoint via `POST /callback/ws/endpoint`.
    pub async fn fetch_ws_endpoint(&self) -> Result<String> {
        let url = format!("{}/callback/ws/endpoint", self.config.resolved_api_base());
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "AppID": self.config.app_id,
                "AppSecret": self.config.app_secret,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Feishu WS endpoint fetch failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Feishu WS endpoint parse failed: {e}")))?;
        body.pointer("/data/URL")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| QwenPawError::Channel("Feishu WS endpoint URL missing".to_string()))
    }
}

#[async_trait]
impl Channel for FeishuChannel {
    fn key(&self) -> &str {
        "feishu"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "feishu".to_string(),
            label: "Feishu / Lark".to_string(),
            description: "Feishu & Lark tenant-token REST + webhook/WS card channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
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

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let token = self.get_tenant_access_token().await?;
        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }

        let (msg_type, content_str) = if self.config.use_interactive_cards {
            let title = meta.get("card_title").and_then(Value::as_str);
            (
                "interactive",
                Self::build_markdown_card(&text, title).to_string(),
            )
        } else {
            ("text", json!({ "text": text }).to_string())
        };

        let reply_msg_id = meta
            .get("reply_message_id")
            .and_then(Value::as_str)
            .or_else(|| to.meta.get("reply_message_id").and_then(Value::as_str));

        let (url, body) = if let Some(mid) = reply_msg_id {
            (
                format!(
                    "{}/open-apis/im/v1/messages/{mid}/reply",
                    self.config.resolved_api_base()
                ),
                json!({
                    "msg_type": msg_type,
                    "content": content_str,
                }),
            )
        } else {
            let receive_id_type = meta
                .get("receive_id_type")
                .and_then(Value::as_str)
                .unwrap_or("chat_id");
            (
                format!(
                    "{}/open-apis/im/v1/messages?receive_id_type={receive_id_type}",
                    self.config.resolved_api_base()
                ),
                json!({
                    "receive_id": to.to_handle(),
                    "msg_type": msg_type,
                    "content": content_str,
                }),
            )
        };

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Feishu send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Feishu send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if !self.config.encrypt_key.is_empty() {
            if let Some(sig) = req.header("x-lark-signature") {
                let ts = req.header("x-lark-request-timestamp").unwrap_or("");
                let nonce = req.header("x-lark-request-nonce").unwrap_or("");
                let expected =
                    Self::compute_event_signature(ts, nonce, &self.config.encrypt_key, &req.body);
                if !ct_eq_str(sig.trim(), &expected) {
                    return Ok(WebhookResponse::unauthorized("Invalid Feishu signature"));
                }
            }
        }

        let payload = req.json_body()?;

        // URL verification challenge handshake
        if payload.get("type").and_then(Value::as_str) == Some("url_verification") {
            if !self.config.verification_token.is_empty() {
                let tok = payload.get("token").and_then(Value::as_str).unwrap_or("");
                if !ct_eq_str(tok, &self.config.verification_token) {
                    return Ok(WebhookResponse::unauthorized(
                        "Invalid Feishu verification token",
                    ));
                }
            }
            let challenge = payload
                .get("challenge")
                .and_then(Value::as_str)
                .unwrap_or("");
            return Ok(WebhookResponse::ok_json(&json!({ "challenge": challenge })));
        }

        let event_type = payload
            .pointer("/header/event_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        if event_type == "im.message.receive_v1" {
            let chat_id = payload
                .pointer("/event/message/chat_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let msg_id = payload
                .pointer("/event/message/message_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let sender_id = payload
                .pointer("/event/sender/sender_id/open_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let content_raw = payload
                .pointer("/event/message/content")
                .and_then(Value::as_str)
                .unwrap_or("{}");
            let text = serde_json::from_str::<Value>(content_raw)
                .ok()
                .and_then(|v| v.get("text").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_default();

            if !text.is_empty() {
                let mut meta = BTreeMap::new();
                meta.insert("chat_id".to_string(), json!(chat_id));
                if !msg_id.is_empty() {
                    meta.insert("reply_message_id".to_string(), json!(msg_id));
                }
                let session_id = format!("feishu:{chat_id}");
                let agent_req = build_agent_request(
                    "feishu",
                    &session_id,
                    sender_id,
                    vec![ContentBlock::text(text)],
                    meta,
                );
                if let Some(ref handler) = self.process {
                    let reply = extract_reply_text_from_events(&handler.process(agent_req).await?);
                    if !reply.is_empty() {
                        let target = ChannelTarget::new("feishu", chat_id, session_id);
                        let send_meta = if !msg_id.is_empty() {
                            json!({ "reply_message_id": msg_id })
                        } else {
                            json!({ "receive_id_type": "chat_id" })
                        };
                        let _ = self
                            .send(&target, &[ContentBlock::text(reply)], &send_meta)
                            .await;
                    }
                }
            }
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(WebhookResponse::ok_json(&json!({ "code": 0 })))
    }
}
