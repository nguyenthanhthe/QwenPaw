//! Built-in Console channel with `ConsolePushStore` and SSE broadcast bus.
//!
//! Mirrors `src/qwenpaw/app/channels/console/channel.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_storage::{ConsolePushMessage, ConsolePushStore};
use qwenpaw_types::schemas::{AgentRequest, ContentBlock, Event, Message};
use qwenpaw_types::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, RwLock};

use crate::base::{
    build_agent_request, extract_text_from_blocks, Channel, ChannelDescriptor,
    ChannelDisplayConfig, ChannelHealth, ChannelRenderer, ChannelStatus, ChannelTarget,
    ProcessHandler, RenderStyle,
};

/// Configuration for [`ConsoleChannel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleChannelConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub bot_prefix: String,
    #[serde(default)]
    pub media_dir: Option<PathBuf>,
    #[serde(default)]
    pub display: ChannelDisplayConfig,
}

fn default_true() -> bool {
    true
}

impl Default for ConsoleChannelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bot_prefix: String::new(),
            media_dir: None,
            display: ChannelDisplayConfig::default(),
        }
    }
}

/// Framed SSE event emitted by [`ConsoleChannel`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleSseFrame {
    pub session_id: String,
    pub payload: Value,
}

impl ConsoleSseFrame {
    /// Format as an HTTP SSE wire frame (`data: <json>\n\n`).
    pub fn to_sse_wire(&self) -> String {
        let data = serde_json::to_string(&self.payload).unwrap_or_else(|_| "{}".to_string());
        format!("data: {data}\n\n")
    }
}

/// Built-in Console channel integrating `qwenpaw_storage::ConsolePushStore` and
/// a live SSE broadcast channel.
pub struct ConsoleChannel {
    config: ConsoleChannelConfig,
    process: Option<Arc<dyn ProcessHandler>>,
    push_store: Arc<ConsolePushStore>,
    renderer: ChannelRenderer,
    sse_tx: broadcast::Sender<ConsoleSseFrame>,
    health: RwLock<ChannelHealth>,
}

impl std::fmt::Debug for ConsoleChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleChannel")
            .field("enabled", &self.config.enabled)
            .finish_non_exhaustive()
    }
}

impl ConsoleChannel {
    pub fn new(
        config: ConsoleChannelConfig,
        push_store: Arc<ConsolePushStore>,
        process: Option<Arc<dyn ProcessHandler>>,
    ) -> Self {
        let (sse_tx, _) = broadcast::channel(256);
        let style = RenderStyle {
            display_config: config.display.clone(),
            ..RenderStyle::default()
        };
        Self {
            config,
            process,
            push_store,
            renderer: ChannelRenderer::new(style),
            sse_tx,
            health: RwLock::new(ChannelHealth::stopped("console")),
        }
    }

    /// Resolve a console session id (`meta["session_id"]` if present, else `"console:<sender>"`).
    pub fn resolve_session_id(&self, sender_id: &str, meta: Option<&Value>) -> String {
        if let Some(sid) = meta
            .and_then(|v| v.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return sid.to_string();
        }
        format!("console:{sender_id}")
    }

    pub fn push_store(&self) -> &Arc<ConsolePushStore> {
        &self.push_store
    }

    /// Subscribe to live SSE frames emitted for console chat turns & proactive pushes.
    pub fn subscribe_sse(&self) -> broadcast::Receiver<ConsoleSseFrame> {
        self.sse_tx.subscribe()
    }

    /// Drain pending push messages for `session_id` (mirroring `GET /api/console/push-messages`).
    pub fn take_push_messages(&self, session_id: &str) -> Vec<ConsolePushMessage> {
        self.push_store.take(session_id)
    }

    /// Run a full console chat turn through [`ProcessHandler`], broadcasting each
    /// [`Event`] over SSE and returning all SSE wire frames.
    pub async fn process_chat_request(&self, request: AgentRequest) -> Result<Vec<String>> {
        let session_id = request
            .session_id
            .clone()
            .unwrap_or_else(|| "console:default".to_string());
        let events = match &self.process {
            Some(handler) => handler.process(request).await?,
            None => Vec::new(),
        };

        let mut frames = Vec::with_capacity(events.len());
        for ev in events {
            let payload = serde_json::to_value(&ev).unwrap_or_else(|_| json!({}));
            let frame = ConsoleSseFrame {
                session_id: session_id.clone(),
                payload,
            };
            frames.push(frame.to_sse_wire());
            let _ = self.sse_tx.send(frame);
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(frames)
    }

    /// Convenience helper for sending a user text turn on the console channel.
    pub async fn submit_text(
        &self,
        user_id: &str,
        session_id: &str,
        text: &str,
    ) -> Result<Vec<Event>> {
        let req = build_agent_request(
            "console",
            session_id,
            user_id,
            vec![ContentBlock::text(text)],
            BTreeMap::new(),
        );
        match &self.process {
            Some(handler) => handler.process(req).await,
            None => Ok(Vec::new()),
        }
    }
}

#[async_trait]
impl Channel for ConsoleChannel {
    fn key(&self) -> &str {
        "console"
    }

    fn descriptor(&self) -> ChannelDescriptor {
        ChannelDescriptor {
            key: "console".to_string(),
            label: "Console".to_string(),
            description: "Built-in web console SSE and push-message channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: true,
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
        let rendered = self.renderer.render_markdown(content);
        let text = if self.config.bot_prefix.is_empty() {
            rendered
        } else {
            format!("{}{rendered}", self.config.bot_prefix)
        };
        let session_id = if !to.session_id.is_empty() {
            to.session_id.clone()
        } else {
            self.resolve_session_id(&to.user_id, Some(meta))
        };
        let sticky = meta.get("sticky").and_then(Value::as_bool).unwrap_or(false);

        if !text.is_empty() {
            self.push_store.append(&session_id, &text, sticky);
            let _ = self.sse_tx.send(ConsoleSseFrame {
                session_id: session_id.clone(),
                payload: json!({
                    "object": "console_push",
                    "session_id": session_id,
                    "text": text,
                    "sticky": sticky,
                }),
            });
        } else {
            let fallback = extract_text_from_blocks(content);
            if !fallback.is_empty() {
                self.push_store.append(&session_id, &fallback, sticky);
            }
        }

        let mut h = self.health.write().await;
        h.last_activity_at = Some(Utc::now());
        Ok(())
    }

    async fn on_event_content(&self, target: &ChannelTarget, msg: &Message) -> Result<()> {
        let parts = self.renderer.message_to_parts(msg);
        if parts.is_empty() {
            return Ok(());
        }
        let meta = serde_json::to_value(&target.meta).unwrap_or(Value::Null);
        self.send(target, &parts, &meta).await
    }
}
