//! Matrix Client-Server v3 channel: `/_matrix/client/v3/sync` long-poll and
//! `/_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}` REST sends.
//!
//! Mirrors `plugins/channel/matrix/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::base::{
    build_agent_request, build_http_client, extract_reply_text_from_events, Channel,
    ChannelDescriptor, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler,
};

/// Configuration for [`MatrixChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub homeserver: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default = "default_sync_timeout")]
    pub sync_timeout_ms: u64,
}

fn default_sync_timeout() -> u64 {
    15_000
}

impl Default for MatrixConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            homeserver: String::new(),
            user_id: String::new(),
            access_token: String::new(),
            bot_prefix: String::new(),
            sync_timeout_ms: default_sync_timeout(),
        }
    }
}

/// Native async Matrix Client-Server v3 channel adapter.
pub struct MatrixChannel {
    config: MatrixConfig,
    http: reqwest::Client,
    process: Option<Arc<dyn ProcessHandler>>,
    renderer: ChannelRenderer,
    since_token: Mutex<Option<String>>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for MatrixChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MatrixChannel")
            .field("homeserver", &self.config.homeserver)
            .field("user_id", &self.config.user_id)
            .finish_non_exhaustive()
    }
}

impl MatrixChannel {
    pub fn new(config: MatrixConfig, process: Option<Arc<dyn ProcessHandler>>) -> Self {
        Self {
            config,
            http: build_http_client(30),
            process,
            renderer: ChannelRenderer::default(),
            since_token: Mutex::new(None),
            health: RwLock::new(ChannelHealth::stopped("matrix")),
        }
    }

    fn base(&self) -> String {
        self.config.homeserver.trim_end_matches('/').to_string()
    }

    /// Perform one `/_matrix/client/v3/sync` call and dispatch room timeline messages.
    pub async fn sync_once(&self) -> Result<usize> {
        let since = self.since_token.lock().await.clone();
        let mut url = format!(
            "{}/_matrix/client/v3/sync?timeout={}",
            self.base(),
            self.config.sync_timeout_ms
        );
        if let Some(ref tok) = since {
            url.push_str(&format!("&since={tok}"));
        }

        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.config.access_token)
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Matrix /sync failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Matrix /sync HTTP {}",
                resp.status()
            )));
        }
        let body: Value = resp
            .json()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Matrix /sync parse failed: {e}")))?;
        if let Some(next_batch) = body.get("next_batch").and_then(Value::as_str) {
            *self.since_token.lock().await = Some(next_batch.to_string());
        }

        let mut handled = 0usize;
        if let Some(join_rooms) = body.pointer("/rooms/join").and_then(Value::as_object) {
            for (room_id, room_val) in join_rooms {
                let events = room_val
                    .pointer("/timeline/events")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for ev in events {
                    if ev.get("type").and_then(Value::as_str) != Some("m.room.message") {
                        continue;
                    }
                    let sender = ev.get("sender").and_then(Value::as_str).unwrap_or("");
                    if sender.is_empty() || sender == self.config.user_id {
                        continue;
                    }
                    let msg_body = ev
                        .pointer("/content/body")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if msg_body.is_empty() {
                        continue;
                    }

                    let mut meta = BTreeMap::new();
                    meta.insert("room_id".to_string(), json!(room_id));
                    let session_id = format!("matrix:{room_id}");
                    let req = build_agent_request(
                        "matrix",
                        &session_id,
                        sender,
                        vec![ContentBlock::text(msg_body)],
                        meta,
                    );
                    if let Some(ref handler) = self.process {
                        let reply = extract_reply_text_from_events(&handler.process(req).await?);
                        if !reply.is_empty() {
                            let target = ChannelTarget::new("matrix", room_id, session_id);
                            let _ = self
                                .send(&target, &[ContentBlock::text(reply)], &json!({}))
                                .await;
                        }
                    }
                    handled += 1;
                }
            }
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(handled)
    }

    /// Join a room via `POST /_matrix/client/v3/rooms/{roomId}/join`.
    pub async fn join_room(&self, room_id: &str) -> Result<()> {
        let url = format!("{}/_matrix/client/v3/rooms/{room_id}/join", self.base());
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.config.access_token)
            .json(&json!({}))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Matrix join_room failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Matrix join_room HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl Channel for MatrixChannel {
    fn key(&self) -> &str {
        "matrix"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "matrix".to_string(),
            label: "Matrix".to_string(),
            description: "Matrix Client-Server v3 /sync + room send channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec!["homeserver".to_string(), "user_id".to_string()],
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
        let room_id = meta
            .get("room_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| to.to_handle());
        let mut body_text = self.renderer.render_markdown(content);
        if !self.config.bot_prefix.is_empty() {
            body_text = format!("{}{body_text}", self.config.bot_prefix);
        }
        let txn_id = Uuid::new_v4().simple().to_string();
        let url = format!(
            "{}/_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}",
            self.base()
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(&self.config.access_token)
            .json(&json!({
                "msgtype": "m.text",
                "body": body_text,
            }))
            .send()
            .await
            .map_err(|e| QwenPawError::Channel(format!("Matrix send failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(QwenPawError::Channel(format!(
                "Matrix send HTTP {}",
                resp.status()
            )));
        }
        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }
}
