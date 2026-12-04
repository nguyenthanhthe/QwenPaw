//! Microsoft Azure Bot Framework channel: OAuth2 client-credentials token
//! cache, JWT Bearer structural validation, Activity v3 webhook, and REST reply.
//!
//! Mirrors `plugins/channel/azure_bot/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

use crate::base::{
    build_agent_request, build_http_client, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, WebhookRequest, WebhookResponse,
};

const DEFAULT_TOKEN_URL: &str =
    "https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token";

/// Configuration for [`AzureBotChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AzureBotConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub app_password: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default = "default_token_url")]
    pub token_url: String,
    #[serde(default)]
    pub service_url: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default)]
    pub require_bearer_jwt: bool,
}

fn default_token_url() -> String {
    DEFAULT_TOKEN_URL.to_string()
}

impl Default for AzureBotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: String::new(),
            app_password: String::new(),
            tenant_id: String::new(),
            token_url: default_token_url(),
            service_url: String::new(),
            bot_prefix: String::new(),
            require_bearer_jwt: false,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedAzureToken {
    token: String,
    expires_at: Instant,
}

/// Validate a Bot Framework Bearer JWT's structure, `aud` == `app_id`, and `exp`.
pub fn validate_bot_framework_jwt_claims(token: &str, expected_app_id: &str) -> Result<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(QwenPawError::Auth(
            "Bot Framework JWT must have 3 segments".to_string(),
        ));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1].as_bytes())
        .or_else(|_| URL_SAFE.decode(parts[1].as_bytes()))
        .map_err(|_| QwenPawError::Auth("Invalid Bot Framework JWT base64".to_string()))?;
    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| QwenPawError::Auth("Invalid Bot Framework JWT JSON".to_string()))?;

    if !expected_app_id.is_empty() {
        let aud = claims.get("aud").and_then(Value::as_str).unwrap_or("");
        if aud != expected_app_id {
            return Err(QwenPawError::Auth(format!(
                "Bot Framework JWT audience mismatch: expected '{expected_app_id}', got '{aud}'"
            )));
        }
    }
    if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
        if exp < Utc::now().timestamp() {
            return Err(QwenPawError::Auth("Bot Framework JWT expired".to_string()));
        }
    }
    Ok(claims)
}

/// Native async Microsoft Azure Bot Framework v3 adapter.
pub struct AzureBotChannel {
    config: AzureBotConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    token_cache: Mutex<Option<CachedAzureToken>>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for AzureBotChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureBotChannel")
            .field("app_id", &self.config.app_id)
            .finish_non_exhaustive()
    }
}

impl AzureBotChannel {
    pub fn new(config: AzureBotConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(20),
            process,
            renderer: ChannelRenderer::default(),
            token_cache: Mutex::new(None),
            health: RwLock::new(ChannelHealth::stopped("azure_bot")),
        }
    }

    /// Acquire and cache an Azure Bot Connector OAuth2 bearer token.
    pub async fn get_connector_token(&self) -> Result<String> {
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
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &self.config.app_id),
                ("client_secret", &self.config.app_password),
                ("scope", "https://api.botframework.com/.default"),
            ])
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Azure Bot token failed: {e}")))?;
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Azure Bot token parse failed: {e}")))?;
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| QwenPawError::Channel("Azure Bot access_token missing".to_string()))?
            .to_string();
        let ttl = body
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(3600)
            .saturating_sub(120);

        let mut guard = self.token_cache.lock().await;
        *guard = Some(CachedAzureToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl.max(30)),
        });
        Ok(token)
    }
}

#[async_trait]
impl Channel for AzureBotChannel {
    fn key(&self) -> &str {
        "azure_bot"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "azure_bot".to_string(),
            label: "Azure Bot".to_string(),
            description: "Microsoft Bot Framework v3 Activity webhook + REST channel".to_string(),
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

    async fn send(&self, to: &ChannelTarget, content: &[ContentBlock], meta: &Value) -> Result<()> {
        let service_url = meta
            .get("service_url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.service_url);
        if service_url.is_empty() {
            return Err(QwenPawError::Channel(
                "Azure Bot service_url missing".to_string(),
            ));
        }

        let conv_id = meta
            .get("conversation_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let reply_to_id = meta.get("activity_id").and_then(Value::as_str);

        let url = match reply_to_id {
            Some(aid) if !aid.is_empty() => format!(
                "{}/v3/conversations/{conv_id}/activities/{aid}",
                service_url.trim_end_matches('/')
            ),
            _ => format!(
                "{}/v3/conversations/{conv_id}/activities",
                service_url.trim_end_matches('/')
            ),
        };

        let mut text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            text = format!("{}{text}", self.config.bot_prefix);
        }

        let mut req = self.http.post(&url).json(&json!({
            "type": "message",
            "text": text,
            "conversation": { "id": conv_id },
        }));
        if !self.config.app_password.is_empty() {
            let token = self.get_connector_token().await?;
            req = req.bearer_auth(token);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Azure Bot reply failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Azure Bot reply HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn handle_webhook(&self, req: &WebhookRequest) -> Result<WebhookResponse> {
        if self.config.require_bearer_jwt {
            let bearer = req
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .unwrap_or("");
            if validate_bot_framework_jwt_claims(bearer, &self.config.app_id).is_err() {
                return Ok(WebhookResponse::unauthorized(
                    "Invalid Azure Bot Framework Bearer JWT",
                ));
            }
        }

        let activity = req.json_body()?;
        if activity.get("type").and_then(Value::as_str) != Some("message") {
            return Ok(WebhookResponse::ok_json(&json!({ "ok": true })));
        }
        let conv_id = activity
            .pointer("/conversation/id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let sender_id = activity
            .pointer("/from/id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let service_url = activity
            .get("serviceUrl")
            .and_then(Value::as_str)
            .unwrap_or(&self.config.service_url);
        let activity_id = activity.get("id").and_then(Value::as_str).unwrap_or("");
        let text = activity
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        if !text.is_empty() {
            let mut meta = BTreeMap::new();
            meta.insert("conversation_id".to_string(), json!(conv_id));
            meta.insert("service_url".to_string(), json!(service_url));
            meta.insert("activity_id".to_string(), json!(activity_id));
            let session_id = format!("azure_bot:{conv_id}");
            let agent_req = build_agent_request(
                "azure_bot",
                &session_id,
                sender_id,
                vec![ContentBlock::text(text)],
                meta.clone(),
            );
            if let Some(ref handler) = self.process {
                let reply = extract_reply_text_from_events(&handler.process(agent_req).await?);
                if !reply.is_empty() && !service_url.is_empty() {
                    let target = ChannelTarget::new("azure_bot", conv_id, session_id);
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
        Ok(WebhookResponse::ok_json(&json!({ "ok": true })))
    }
}
