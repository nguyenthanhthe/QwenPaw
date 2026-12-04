//! Native async Chrome DevTools Protocol (CDP) client over `tokio-tungstenite`.
//!
//! Supports direct `ws://` / `wss://` endpoints as well as HTTP DevTools URLs
//! (automatically discovering `webSocketDebuggerUrl` from `/json/version`),
//! concurrent JSON-RPC request/response correlation by monotonic ID, CDP event
//! broadcasting, and typed wrappers for Page, Runtime, Accessibility, DOM, and
//! Target domains.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::contracts::{
    BrowserError, ContextVersion, Coverage, ErrorCategory, Observation, ObservedElement,
};

const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(30);
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// One unsolicited CDP protocol event emitted by the remote browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CdpEvent {
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default, rename = "sessionId")]
    pub session_id: Option<String>,
}

/// Summary of one browser target returned by `Target.getTargets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpTargetInfo {
    #[serde(rename = "targetId")]
    pub target_id: String,
    #[serde(rename = "type")]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub attached: bool,
}

/// Result of `Page.navigate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpNavigateResult {
    #[serde(default, rename = "frameId")]
    pub frame_id: String,
    #[serde(default, rename = "loaderId")]
    pub loader_id: Option<String>,
    #[serde(default, rename = "errorText")]
    pub error_text: Option<String>,
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

/// Async Chrome DevTools Protocol client connected to a browser WebSocket endpoint.
pub struct CdpClient {
    endpoint: String,
    outbound: mpsc::UnboundedSender<WsMessage>,
    pending: PendingMap,
    next_id: AtomicU64,
    connected: Arc<AtomicBool>,
    events_tx: broadcast::Sender<CdpEvent>,
    io_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for CdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpClient")
            .field("endpoint", &self.endpoint)
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl CdpClient {
    /// Discover a DevTools WebSocket URL from an HTTP base URL via `/json/version`.
    pub async fn discover_ws_endpoint(base_url: &str) -> Result<String> {
        let version_url = format!("{}/json/version", base_url.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("HTTP client init failed: {e}")))?;
        let resp = client.get(&version_url).send().await.map_err(|e| {
            QwenPawError::from(BrowserError::retryable(
                "CDP endpoint discovery failed",
                format!("{version_url}: {e}"),
            ))
        })?;
        let payload: Value = resp.json().await.map_err(|e| {
            QwenPawError::from(BrowserError::retryable(
                "CDP endpoint discovery failed",
                format!("{version_url}: {e}"),
            ))
        })?;
        let endpoint = payload
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                QwenPawError::from(BrowserError::retryable(
                    "CDP endpoint discovery failed: missing webSocketDebuggerUrl",
                    &version_url,
                ))
            })?;
        Ok(endpoint.to_string())
    }

    /// Connect to a CDP `ws://`, `wss://`, or HTTP DevTools endpoint.
    pub async fn connect(ws_or_http_url: &str) -> Result<Self> {
        let ws_url =
            if ws_or_http_url.starts_with("http://") || ws_or_http_url.starts_with("https://") {
                Self::discover_ws_endpoint(ws_or_http_url).await?
            } else {
                ws_or_http_url.to_string()
            };

        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .map_err(|e| {
                QwenPawError::from(BrowserError::retryable(
                    "CDP WebSocket connect failed",
                    format!("{ws_url}: {e}"),
                ))
            })?;

        let (mut sink, mut stream) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<WsMessage>();
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let connected = Arc::new(AtomicBool::new(true));
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let pending_reader = Arc::clone(&pending);
        let connected_reader = Arc::clone(&connected);
        let events_reader = events_tx.clone();

        let io_task = tokio::spawn(async move {
            let writer = async {
                while let Some(msg) = outbound_rx.recv().await {
                    let is_close = matches!(msg, WsMessage::Close(_));
                    if sink.send(msg).await.is_err() || is_close {
                        break;
                    }
                }
            };

            let reader = async {
                while let Some(frame) = stream.next().await {
                    match frame {
                        Ok(WsMessage::Text(text)) => {
                            if let Ok(msg) = serde_json::from_str::<Value>(&text) {
                                dispatch_inbound_cdp(msg, &pending_reader, &events_reader).await;
                            }
                        }
                        Ok(WsMessage::Binary(bin)) => {
                            if let Ok(msg) = serde_json::from_slice::<Value>(&bin) {
                                dispatch_inbound_cdp(msg, &pending_reader, &events_reader).await;
                            }
                        }
                        Ok(WsMessage::Close(_)) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            };

            tokio::select! {
                _ = writer => {}
                _ = reader => {}
            }

            connected_reader.store(false, Ordering::SeqCst);
            let mut map = pending_reader.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(QwenPawError::from(BrowserError::retryable(
                    "CDP connection closed",
                    "",
                ))));
            }
        });

        Ok(Self {
            endpoint: ws_url,
            outbound: outbound_tx,
            pending,
            next_id: AtomicU64::new(1),
            connected,
            events_tx,
            io_task: Mutex::new(Some(io_task)),
        })
    }

    /// Return the resolved WebSocket endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Return whether the underlying WebSocket transport is still open.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Subscribe to unsolicited CDP events emitted on this connection.
    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    /// Send a raw CDP JSON-RPC command and wait for its matching response.
    pub async fn send(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        if !self.is_connected() {
            return Err(QwenPawError::from(BrowserError::retryable(
                "CDP connection closed",
                "",
            )));
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().await;
            map.insert(id, tx);
        }

        let mut payload = Map::new();
        payload.insert("id".to_string(), json!(id));
        payload.insert("method".to_string(), json!(method));
        payload.insert(
            "params".to_string(),
            if params.is_object() {
                params
            } else {
                json!({})
            },
        );
        if let Some(sid) = session_id {
            if !sid.is_empty() {
                payload.insert("sessionId".to_string(), json!(sid));
            }
        }

        let encoded = serde_json::to_string(&Value::Object(payload))?;
        if self.outbound.send(WsMessage::Text(encoded)).is_err() {
            let mut map = self.pending.lock().await;
            map.remove(&id);
            return Err(QwenPawError::from(BrowserError::retryable(
                "CDP connection closed",
                "",
            )));
        }

        let wait_limit = timeout.unwrap_or(DEFAULT_CDP_TIMEOUT);
        match tokio::time::timeout(wait_limit, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(QwenPawError::from(BrowserError::retryable(
                "CDP connection closed",
                "",
            ))),
            Err(_) => {
                let mut map = self.pending.lock().await;
                map.remove(&id);
                Err(QwenPawError::from(BrowserError::retryable(
                    "CDP request timed out",
                    format!("method={method}"),
                )))
            }
        }
    }

    /// Navigate a page target via `Page.navigate`.
    pub async fn page_navigate(
        &self,
        url: &str,
        session_id: Option<&str>,
    ) -> Result<CdpNavigateResult> {
        let result = self
            .send("Page.navigate", json!({ "url": url }), session_id, None)
            .await?;
        let parsed: CdpNavigateResult = serde_json::from_value(result)?;
        Ok(parsed)
    }

    /// Evaluate a JavaScript expression via `Runtime.evaluate`.
    pub async fn runtime_evaluate(
        &self,
        expression: &str,
        await_promise: bool,
        return_by_value: bool,
        session_id: Option<&str>,
    ) -> Result<Value> {
        self.send(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "awaitPromise": await_promise,
                "returnByValue": return_by_value,
            }),
            session_id,
            None,
        )
        .await
    }

    /// Capture a screenshot via `Page.captureScreenshot`, returning base64 data.
    pub async fn capture_screenshot(
        &self,
        format: &str,
        quality: Option<u8>,
        from_surface: bool,
        session_id: Option<&str>,
    ) -> Result<String> {
        let mut params = Map::new();
        params.insert("format".to_string(), json!(format));
        params.insert("fromSurface".to_string(), json!(from_surface));
        if let Some(q) = quality {
            params.insert("quality".to_string(), json!(q.clamp(1, 100)));
        }
        let result = self
            .send(
                "Page.captureScreenshot",
                Value::Object(params),
                session_id,
                None,
            )
            .await?;
        let data = result.get("data").and_then(Value::as_str).ok_or_else(|| {
            QwenPawError::from(BrowserError::fatal(
                "Page.captureScreenshot missing base64 data",
                "",
            ))
        })?;
        Ok(data.to_string())
    }

    /// Capture a screenshot and decode its raw image bytes.
    pub async fn capture_screenshot_bytes(
        &self,
        format: &str,
        quality: Option<u8>,
        session_id: Option<&str>,
    ) -> Result<Vec<u8>> {
        let b64 = self
            .capture_screenshot(format, quality, true, session_id)
            .await?;
        BASE64_STANDARD.decode(b64.trim()).map_err(|e| {
            QwenPawError::ExternalService(format!("invalid CDP screenshot base64: {e}"))
        })
    }

    /// Fetch the DOM root document via `DOM.getDocument`.
    pub async fn dom_document(&self, depth: i32, session_id: Option<&str>) -> Result<Value> {
        self.send(
            "DOM.getDocument",
            json!({ "depth": depth, "pierce": true }),
            session_id,
            None,
        )
        .await
    }

    /// Fetch an accessibility snapshot via `Accessibility.getFullAXTree` and map
    /// non-ignored nodes into a unified [`Observation`].
    pub async fn accessibility_snapshot(
        &self,
        max_depth: Option<u32>,
        session_id: Option<&str>,
    ) -> Result<Observation> {
        let mut params = Map::new();
        if let Some(depth) = max_depth {
            params.insert("depth".to_string(), json!(depth));
        }
        let result = self
            .send(
                "Accessibility.getFullAXTree",
                Value::Object(params),
                session_id,
                None,
            )
            .await?;
        Ok(parse_ax_tree_observation(&result))
    }

    /// List open targets via `Target.getTargets`.
    pub async fn target_list(&self) -> Result<Vec<CdpTargetInfo>> {
        let result = self
            .send("Target.getTargets", json!({}), None, None)
            .await?;
        let infos = result
            .get("targetInfos")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let targets: Vec<CdpTargetInfo> = serde_json::from_value(infos)?;
        Ok(targets)
    }

    /// Open a new tab/target via `Target.createTarget` and return its `targetId`.
    pub async fn target_create(&self, url: &str) -> Result<String> {
        let result = self
            .send("Target.createTarget", json!({ "url": url }), None, None)
            .await?;
        result
            .get("targetId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                QwenPawError::from(BrowserError::fatal(
                    "Target.createTarget missing targetId",
                    "",
                ))
            })
    }

    /// Attach to a target with flattened session routing (`Target.attachToTarget`).
    pub async fn target_attach(&self, target_id: &str) -> Result<String> {
        let result = self
            .send(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
                None,
            )
            .await?;
        result
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                QwenPawError::from(BrowserError::fatal(
                    "Target.attachToTarget missing sessionId",
                    "",
                ))
            })
    }

    /// Activate a target tab via `Target.activateTarget`.
    pub async fn target_activate(&self, target_id: &str) -> Result<()> {
        self.send(
            "Target.activateTarget",
            json!({ "targetId": target_id }),
            None,
            None,
        )
        .await?;
        Ok(())
    }

    /// Close a target tab via `Target.closeTarget`.
    pub async fn target_close(&self, target_id: &str) -> Result<bool> {
        let result = self
            .send(
                "Target.closeTarget",
                json!({ "targetId": target_id }),
                None,
                None,
            )
            .await?;
        Ok(result
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(true))
    }

    /// Close the WebSocket transport and await the background I/O task.
    pub async fn close(&self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.outbound.send(WsMessage::Close(None));
        let handle = self.io_task.lock().await.take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

async fn dispatch_inbound_cdp(
    msg: Value,
    pending: &PendingMap,
    events_tx: &broadcast::Sender<CdpEvent>,
) {
    if let Some(id) = msg.get("id").and_then(Value::as_u64) {
        let waiter = {
            let mut map = pending.lock().await;
            map.remove(&id)
        };
        if let Some(tx) = waiter {
            if let Some(err_val) = msg.get("error") {
                let err = BrowserError::new(ErrorCategory::Fatal, "fatal", err_val.to_string());
                let _ = tx.send(Err(QwenPawError::from(err)));
            } else {
                let result = msg.get("result").cloned().unwrap_or_else(|| json!({}));
                let _ = tx.send(Ok(result));
            }
        }
        return;
    }

    if let Some(method) = msg.get("method").and_then(Value::as_str) {
        let event = CdpEvent {
            method: method.to_string(),
            params: msg.get("params").cloned().unwrap_or_else(|| json!({})),
            session_id: msg
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        let _ = events_tx.send(event);
    }
}

/// Convert a CDP `Accessibility.getFullAXTree` response into an [`Observation`].
pub fn parse_ax_tree_observation(result: &Value) -> Observation {
    let nodes = result
        .get("nodes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();

    let mut elements = Vec::new();
    let mut lines = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        if node
            .get("ignored")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let role = ax_value_str(node.get("role")).unwrap_or_default();
        let name = ax_value_str(node.get("name")).unwrap_or_default();
        let value = ax_value_str(node.get("value")).unwrap_or_default();
        if role.is_empty() && name.is_empty() && value.is_empty() {
            continue;
        }
        let ref_id = node
            .get("nodeId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| Some(format!("ax_{idx}")));
        let text = if value.is_empty() {
            name.clone()
        } else {
            value
        };
        if !name.is_empty() {
            lines.push(format!("[{role}] {name}"));
        } else if !text.is_empty() {
            lines.push(format!("[{role}] {text}"));
        }
        elements.push(ObservedElement {
            role,
            name,
            text,
            ref_id,
        });
    }

    let match_count = elements.len();
    Observation {
        elements,
        coverage: Coverage::Complete,
        gaps: Vec::new(),
        context_version: ContextVersion::new(Uuid::new_v4().simple().to_string()),
        cursor: None,
        text: lines.join("\n"),
        match_count: Some(match_count),
        coverage_note: String::new(),
    }
}

fn ax_value_str(field: Option<&Value>) -> Option<String> {
    let f = field?;
    if let Some(s) = f.as_str() {
        return Some(s.to_string());
    }
    let inner = f.get("value")?;
    if let Some(s) = inner.as_str() {
        Some(s.to_string())
    } else if inner.is_null() {
        None
    } else {
        Some(inner.to_string())
    }
}
