//! Chrome Native Messaging WebSocket bridge hub, authentication token pairing,
//! protocol handshake, command receipts, and `/api/browser/chrome/*` observation views.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use qwenpaw_types::constants::resolve_working_dir;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc, oneshot, RwLock};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;
use uuid::Uuid;

use crate::contracts::{BrowserError, BrowserErrorCode, ErrorCategory};

/// Frozen Chrome Native Messaging wire-protocol constants (`chrome/protocol.py`).
pub const PROTOCOL_VERSION: u32 = 2;
pub const MIN_COMPATIBLE_PROTOCOL_VERSION: u32 = 2;
pub const NM_MAX_INBOUND_BYTES: usize = 64 * 1024 * 1024;
pub const NM_MAX_OUTBOUND_BYTES: usize = 1024 * 1024;
pub const MIN_HEALTHY_PLUGIN_BUILD: &str = "2026-07-27T23:24:00Z";
pub const DEFAULT_WS_URL: &str = "ws://127.0.0.1:8088/api/ws/chrome";
pub const DEFAULT_REQUEST_TIMEOUT_SECONDS: f64 = 30.0;
pub const JSONRPC_VERSION: &str = "2.0";

pub const NM_CLOSE_STDIN_EOF: u16 = 4000;
pub const NM_CLOSE_FRAME_PROTOCOL: u16 = 4001;
pub const NM_CLOSE_INBOUND_TOO_LARGE: u16 = 4002;
pub const NM_CLOSE_INTERNAL_ERROR: u16 = 4003;

pub const EXTENSION_COMMANDS: &[&str] = &[
    "cdp.send",
    "command.execute",
    "command.status",
    "tabs.list",
    "tab.attach",
    "tab.detach",
    "tab.ensure",
    "tab.activate",
    "tab.close",
    "tab.create",
    "tab.metadata.commit",
    "banner.show",
    "banner.hide",
    "file.upload",
    "download.read",
    "dialog.set",
    "extension.open_extensions_manager",
    "status.get",
    "bridge.connect",
    "extension.reload",
];

/// Return core contract values mirrored by plugin builds for drift comparison.
pub fn contract_snapshot() -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert("protocolVersion".to_string(), json!(PROTOCOL_VERSION));
    map.insert(
        "minCompatibleProtocolVersion".to_string(),
        json!(MIN_COMPATIBLE_PROTOCOL_VERSION),
    );
    map.insert("nmMaxInboundBytes".to_string(), json!(NM_MAX_INBOUND_BYTES));
    map.insert(
        "nmMaxOutboundBytes".to_string(),
        json!(NM_MAX_OUTBOUND_BYTES),
    );
    map
}

/// Return Native Messaging close codes and their short diagnostic labels.
pub fn close_code_catalog() -> BTreeMap<u16, &'static str> {
    BTreeMap::from([
        (NM_CLOSE_STDIN_EOF, "stdin_eof"),
        (NM_CLOSE_FRAME_PROTOCOL, "frame_protocol_error"),
        (NM_CLOSE_INBOUND_TOO_LARGE, "inbound_frame_too_large"),
        (NM_CLOSE_INTERNAL_ERROR, "host_internal_error"),
    ])
}

fn disconnect_message(close_code: Option<u16>, close_reason: &str) -> String {
    let base = match close_code.unwrap_or(0) {
        NM_CLOSE_STDIN_EOF => "Chrome closed the native messaging host (normal shutdown).",
        NM_CLOSE_FRAME_PROTOCOL => {
            "The native messaging channel received a malformed frame; the connection was reset."
        }
        NM_CLOSE_INBOUND_TOO_LARGE => {
            "A page observation was too large for the native messaging channel; narrow the query and retry."
        }
        NM_CLOSE_INTERNAL_ERROR => {
            "The native messaging host hit an internal error; see ~/.qwenpaw/logs/nm-host.log."
        }
        _ => "NM bridge disconnected (no close reason reported).",
    };
    if close_reason.is_empty() {
        base.to_string()
    } else {
        format!("{base} Reported reason: {close_reason}")
    }
}

/// Closed receipt states persisted by the extension executor (`ReceiptState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReceiptState {
    Received,
    Running,
    Completed,
}

/// Observed command states reported by `command.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandObservedState {
    Completed,
    NotStarted,
    InFlight,
    Abandoned,
    Lost,
    Unknown,
}

impl CommandObservedState {
    /// Only `COMPLETED` and `NOT_STARTED` are conclusive for retry decisions.
    pub fn is_conclusive(self) -> bool {
        matches!(self, Self::Completed | Self::NotStarted)
    }
}

/// One observed extension receipt for an exact command (`CommandReceipt`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandReceipt {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    #[serde(rename = "commandId")]
    pub command_id: String,
    #[serde(rename = "commandFingerprint")]
    pub command_fingerprint: String,
    pub state: ReceiptState,
    #[serde(default)]
    pub result: Option<Value>,
}

/// Host projection when a target receipt is absent or evicted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandFactProjection {
    #[serde(rename = "observedState")]
    pub observed_state: CommandObservedState,
}

/// Typed `command.execute` transport response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandExecutionResponse {
    pub receipt: CommandReceipt,
}

/// Typed read-only `command.status` response for one target command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandStatusResponse {
    #[serde(rename = "targetReceipt")]
    pub target_receipt: Option<CommandReceipt>,
    #[serde(rename = "targetCommandFact")]
    pub target_command_fact: CommandFactProjection,
}

/// Event broadcast from the connected Chrome extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeEvent {
    pub method: String,
    pub params: Value,
}

/// Lifecycle fields exposed by `/api/browser/chrome/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeLifecycleView {
    pub connected: bool,
    pub connected_since: Option<DateTime<Utc>>,
    pub last_connected_at: Option<DateTime<Utc>>,
    pub last_disconnected_at: Option<DateTime<Utc>>,
    pub last_disconnect_reason: String,
    pub last_error_code: String,
    pub last_error_message: String,
    pub last_request_timeout_at: Option<DateTime<Utc>>,
    pub reconnect_count: u64,
}

/// One diagnostic check row in `/api/browser/chrome/self-test` & contract health.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeProbeCheck {
    pub name: String,
    pub passed: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub repair_action: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Full self-test response payload (`POST /api/browser/chrome/self-test`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeSelfTestResult {
    pub status: String,
    pub checked_at: DateTime<Utc>,
    pub duration_ms: f64,
    pub checks: Vec<BridgeProbeCheck>,
}

/// Full bridge snapshot matching `NMBridge.snapshot()`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeSnapshot {
    pub connected: bool,
    pub connected_since: Option<DateTime<Utc>>,
    pub extension_version: String,
    pub extension_contract: BTreeMap<String, Value>,
    pub extension_build: BTreeMap<String, Value>,
    pub last_extension_disconnect: BTreeMap<String, Value>,
    pub last_connected_at: Option<DateTime<Utc>>,
    pub last_disconnected_at: Option<DateTime<Utc>>,
    pub last_disconnect_reason: String,
    pub last_error_code: String,
    pub last_error_message: String,
    pub last_request_timeout_at: Option<DateTime<Utc>>,
    pub reconnect_count: u64,
    pub last_self_test: Option<BridgeSelfTestResult>,
}

/// Backend summary embedded inside `GET /api/browser/chrome/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromeBackendSummary {
    pub identity_config: String,
    pub chrome_available: bool,
}

/// Status response matching `GET /api/browser/chrome/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromeConnectionStatus {
    pub connected: bool,
    pub connected_since: Option<DateTime<Utc>>,
    pub extension_version: String,
    pub bridge_lifecycle: BridgeLifecycleView,
    pub last_extension_disconnect: BTreeMap<String, Value>,
    pub contract_health: BridgeProbeCheck,
    pub last_self_test: Option<BridgeSelfTestResult>,
    pub readiness_state: String,
    pub backend: ChromeBackendSummary,
}

/// Trace listing response matching `GET /api/browser/chrome/traces`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeTraceResponse {
    pub session_id: String,
    pub limit: usize,
    pub events: Vec<Value>,
    pub status: String,
    pub code: String,
    pub message: String,
}

struct ActiveConnection {
    id: u64,
    outbound: mpsc::UnboundedSender<Value>,
}

struct HubState {
    config_path: PathBuf,
    ws_url: String,
    token: Option<String>,
    active: Option<ActiveConnection>,
    ready: bool,
    closed: bool,
    protocol_error: Option<Value>,
    connected_since: Option<DateTime<Utc>>,
    extension_version: String,
    extension_contract: BTreeMap<String, Value>,
    extension_build: BTreeMap<String, Value>,
    last_extension_disconnect: BTreeMap<String, Value>,
    last_connected_at: Option<DateTime<Utc>>,
    last_disconnected_at: Option<DateTime<Utc>>,
    last_disconnect_reason: String,
    last_error_code: String,
    last_error_message: String,
    last_request_timeout_at: Option<DateTime<Utc>>,
    reconnect_count: u64,
    last_self_test: Option<BridgeSelfTestResult>,
    pending: HashMap<u64, oneshot::Sender<Result<Value>>>,
    receipts: HashMap<(String, String), CommandReceipt>,
}

impl HubState {
    fn new(config_path: PathBuf, ws_url: String) -> Self {
        Self {
            config_path,
            ws_url,
            token: None,
            active: None,
            ready: false,
            closed: false,
            protocol_error: None,
            connected_since: None,
            extension_version: String::new(),
            extension_contract: BTreeMap::new(),
            extension_build: BTreeMap::new(),
            last_extension_disconnect: BTreeMap::new(),
            last_connected_at: None,
            last_disconnected_at: None,
            last_disconnect_reason: String::new(),
            last_error_code: String::new(),
            last_error_message: String::new(),
            last_request_timeout_at: None,
            reconnect_count: 0,
            last_self_test: None,
            pending: HashMap::new(),
            receipts: HashMap::new(),
        }
    }

    fn is_connected(&self) -> bool {
        !self.closed && self.active.is_some() && self.ready
    }

    fn update_extension_meta(&mut self, payload: &Value) {
        if let Some(obj) = payload.get("contract").and_then(Value::as_object) {
            self.extension_contract = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        }
        if let Some(obj) = payload.get("build").and_then(Value::as_object) {
            self.extension_build = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        }
        if let Some(obj) = payload.get("lastDisconnect").and_then(Value::as_object) {
            self.last_extension_disconnect =
                obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        }
        let version = payload
            .get("extension_version")
            .or_else(|| payload.get("extensionVersion"))
            .or_else(|| payload.get("version"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !version.is_empty() {
            self.extension_version = version.to_string();
        }
    }

    fn mark_ready(&mut self, hello: &Value) {
        if self.closed {
            return;
        }
        let now = Utc::now();
        if self.last_connected_at.is_some() {
            self.reconnect_count += 1;
        }
        self.ready = true;
        self.connected_since = Some(now);
        self.last_connected_at = Some(now);
        self.last_error_code.clear();
        self.last_error_message.clear();
        self.update_extension_meta(hello);
    }

    fn mark_not_ready(&mut self, reason: &str, message: &str, code: BrowserErrorCode) {
        self.ready = false;
        self.connected_since = None;
        self.extension_version.clear();
        self.extension_contract.clear();
        self.extension_build.clear();
        self.last_disconnected_at = Some(Utc::now());
        self.last_disconnect_reason = reason.to_string();
        self.last_error_code = code.as_str().to_string();
        self.last_error_message = message.to_string();
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(Err(QwenPawError::from(
                BrowserError::new(ErrorCategory::Reroute, "reroute", message)
                    .with_code(BrowserErrorCode::BridgeDisconnected),
            )));
        }
    }

    fn snapshot(&self) -> BridgeSnapshot {
        BridgeSnapshot {
            connected: self.is_connected(),
            connected_since: self.connected_since,
            extension_version: self.extension_version.clone(),
            extension_contract: self.extension_contract.clone(),
            extension_build: self.extension_build.clone(),
            last_extension_disconnect: self.last_extension_disconnect.clone(),
            last_connected_at: self.last_connected_at,
            last_disconnected_at: self.last_disconnected_at,
            last_disconnect_reason: self.last_disconnect_reason.clone(),
            last_error_code: self.last_error_code.clone(),
            last_error_message: self.last_error_message.clone(),
            last_request_timeout_at: self.last_request_timeout_at,
            reconnect_count: self.reconnect_count,
            last_self_test: self.last_self_test.clone(),
        }
    }
}

/// Central hub for the Chrome Native Messaging WebSocket bridge (`/api/ws/chrome`
/// and `/api/browser/chrome/*`).
pub struct ChromeBridgeHub {
    state: Arc<RwLock<HubState>>,
    next_request_id: AtomicU64,
    next_conn_id: AtomicU64,
    events_tx: broadcast::Sender<BridgeEvent>,
}

impl std::fmt::Debug for ChromeBridgeHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChromeBridgeHub").finish()
    }
}

impl Default for ChromeBridgeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ChromeBridgeHub {
    /// Create a bridge hub rooted at the default `WORKING_DIR/nm-bridge.json`.
    pub fn new() -> Self {
        let config_path = resolve_working_dir().join("nm-bridge.json");
        Self::with_config(config_path, DEFAULT_WS_URL.to_string())
    }

    /// Create a bridge hub with an explicit token config file path and WebSocket URL.
    pub fn with_config(config_path: PathBuf, ws_url: String) -> Self {
        let (events_tx, _) = broadcast::channel(128);
        Self {
            state: Arc::new(RwLock::new(HubState::new(config_path, ws_url))),
            next_request_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            events_tx,
        }
    }

    /// Subscribe to extension bridge events (e.g. `bridge.connected`, `load`, `dialog`).
    pub fn subscribe_events(&self) -> broadcast::Receiver<BridgeEvent> {
        self.events_tx.subscribe()
    }

    /// Materialize and persist the bridge authentication token before the first handshake.
    pub async fn prime_bridge_token(&self) -> Result<String> {
        self.expected_token().await
    }

    /// Configure token + WS URL and atomically persist `nm-bridge.json` (`0o600` on Unix).
    pub async fn configure_bridge(
        &self,
        token: Option<String>,
        ws_url: Option<String>,
        config_path: Option<PathBuf>,
    ) -> Result<String> {
        let mut guard = self.state.write().await;
        if let Some(p) = config_path {
            guard.config_path = p;
        }
        if let Some(u) = ws_url {
            guard.ws_url = u;
        }
        let chosen_token = token
            .filter(|t| !t.trim().is_empty())
            .or_else(|| read_token_from_disk(&guard.config_path))
            .unwrap_or_else(generate_bridge_token);

        write_bridge_config_atomic(&guard.config_path, &guard.ws_url, &chosen_token)?;
        guard.token = Some(chosen_token.clone());
        Ok(chosen_token)
    }

    /// Return the authoritative bridge token, preferring the on-disk config file
    /// over in-memory cache (matching `ws_handler._expected_token`).
    pub async fn expected_token(&self) -> Result<String> {
        let (path, cached) = {
            let guard = self.state.read().await;
            (guard.config_path.clone(), guard.token.clone())
        };
        if let Some(file_tok) = read_token_from_disk(&path) {
            let mut guard = self.state.write().await;
            guard.token = Some(file_tok.clone());
            return Ok(file_tok);
        }
        if let Some(tok) = cached {
            return Ok(tok);
        }
        self.configure_bridge(None, None, None).await
    }

    /// Constant-time verification of a candidate bearer/query token.
    pub async fn verify_token(&self, candidate: &str) -> Result<bool> {
        let expected = self.expected_token().await?;
        let a = candidate.trim().as_bytes();
        let b = expected.as_bytes();
        Ok(a.len() == b.len() && bool::from(a.ct_eq(b)))
    }

    /// Extract a token from an `Authorization: Bearer <tok>` header or query string.
    pub fn extract_request_token(
        authorization_header: Option<&str>,
        query_token: Option<&str>,
    ) -> String {
        if let Some(header) = authorization_header {
            let trimmed = header.trim();
            if trimmed
                .as_bytes()
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bearer "))
            {
                return trimmed[7..].trim().to_string();
            }
        }
        query_token.unwrap_or("").trim().to_string()
    }

    /// Return whether an extension WebSocket is attached and has completed `hello`.
    pub async fn is_connected(&self) -> bool {
        self.state.read().await.is_connected()
    }

    /// Attach a new outbound WebSocket message channel, returning its connection ID.
    pub async fn attach_connection(&self, outbound: mpsc::UnboundedSender<Value>) -> Result<u64> {
        let mut guard = self.state.write().await;
        if guard.closed {
            return Err(QwenPawError::from(
                BrowserError::new(ErrorCategory::Reroute, "reroute", "NM bridge is closed")
                    .with_code(BrowserErrorCode::BridgeDisconnected),
            ));
        }
        if guard.active.is_some() {
            guard.mark_not_ready(
                "replaced",
                "NM bridge connection replaced by a newer client.",
                BrowserErrorCode::BridgeDisconnected,
            );
        }
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::SeqCst);
        guard.active = Some(ActiveConnection {
            id: conn_id,
            outbound,
        });
        Ok(conn_id)
    }

    /// Detach a connection if it is still the active socket, failing pending waiters.
    pub async fn detach_connection(
        &self,
        conn_id: u64,
        reason: &str,
        close_code: Option<u16>,
        close_reason: &str,
    ) {
        let mut guard = self.state.write().await;
        if guard.active.as_ref().map(|a| a.id) != Some(conn_id) {
            return;
        }
        let msg = disconnect_message(close_code, close_reason);
        guard.mark_not_ready(reason, &msg, BrowserErrorCode::BridgeDisconnected);
        guard.active = None;
    }

    /// Process one incoming JSON message from connection `conn_id`.
    /// Returns an optional reply JSON message (such as `hello_ack`) to send back.
    pub async fn handle_ws_message(&self, conn_id: u64, message: Value) -> Option<Value> {
        if message.get("type").and_then(Value::as_str) == Some("hello") {
            let mut guard = self.state.write().await;
            if guard.active.as_ref().map(|a| a.id) != Some(conn_id) {
                return None;
            }
            let ack = handle_hello_locked(&mut guard, &message);
            if ack.get("status").and_then(Value::as_str) == Some("ok") {
                guard.mark_ready(&message);
            } else {
                guard.active = None;
            }
            return Some(ack);
        }

        if let Some(req_id) = message.get("id").and_then(Value::as_u64) {
            let waiter = {
                let mut guard = self.state.write().await;
                guard.pending.remove(&req_id)
            };
            if let Some(tx) = waiter {
                let _ = tx.send(Ok(message));
            }
            return None;
        }

        if message.get("id").is_none() {
            if let Some(err_obj) = message.get("error").and_then(Value::as_object) {
                let mut guard = self.state.write().await;
                if guard.pending.len() == 1 {
                    if let Some((&only_id, _)) = guard.pending.iter().next() {
                        if let Some(tx) = guard.pending.remove(&only_id) {
                            let wire_msg = wire_error_message(err_obj);
                            let _ =
                                tx.send(Err(QwenPawError::from(BrowserError::fatal(wire_msg, ""))));
                        }
                    }
                }
                return None;
            }
        }

        if let Some(method) = message.get("method").and_then(Value::as_str) {
            let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
            if method == "bridge.connected" {
                let mut guard = self.state.write().await;
                if guard.active.as_ref().map(|a| a.id) == Some(conn_id) {
                    guard.update_extension_meta(&params);
                }
            } else if method == "bridge.disconnected" {
                let reason = params
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("disconnected");
                self.detach_connection(conn_id, reason, None, "").await;
            }
            let _ = self.events_tx.send(BridgeEvent {
                method: method.to_string(),
                params,
            });
        }
        None
    }

    /// Drive a `tokio_tungstenite::WebSocketStream` directly against this hub.
    pub async fn serve_ws_stream<S>(&self, ws_stream: WebSocketStream<S>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sink, mut stream) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
        let conn_id = self.attach_connection(out_tx.clone()).await?;

        let writer = tokio::spawn(async move {
            while let Some(val) = out_rx.recv().await {
                if let Ok(text) = serde_json::to_string(&val) {
                    if sink.send(WsMessage::Text(text)).await.is_err() {
                        break;
                    }
                }
            }
            let _ = sink.send(WsMessage::Close(None)).await;
        });

        let mut close_code: Option<u16> = None;
        let mut close_reason = String::new();

        while let Some(frame) = stream.next().await {
            match frame {
                Ok(WsMessage::Text(text)) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&text) {
                        let is_hello = msg.get("type").and_then(Value::as_str) == Some("hello");
                        let is_disconnect = msg.get("method").and_then(Value::as_str)
                            == Some("bridge.disconnected");
                        if let Some(reply) = self.handle_ws_message(conn_id, msg).await {
                            let ok = reply.get("status").and_then(Value::as_str) == Some("ok");
                            let _ = out_tx.send(reply);
                            if is_hello && !ok {
                                break;
                            }
                        }
                        if is_disconnect {
                            break;
                        }
                    }
                }
                Ok(WsMessage::Close(frame_opt)) => {
                    if let Some(cf) = frame_opt {
                        close_code = Some(cf.code.into());
                        close_reason = cf.reason.into_owned();
                    }
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        drop(out_tx);
        let _ = writer.await;
        self.detach_connection(conn_id, "websocket_disconnect", close_code, &close_reason)
            .await;
        Ok(())
    }

    /// Send a JSON-RPC 2.0 request to the connected Chrome extension and await the reply.
    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let timeout =
            timeout.unwrap_or_else(|| Duration::from_secs_f64(DEFAULT_REQUEST_TIMEOUT_SECONDS));
        let req_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);

        let envelope = json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": req_id,
            "method": method,
            "params": if params.is_object() { params } else { json!({}) },
        });
        let encoded_len = serde_json::to_vec(&envelope)?.len();
        if encoded_len > NM_MAX_OUTBOUND_BYTES {
            return Err(QwenPawError::from(
                BrowserError::fatal(
                    format!(
                        "command payload is {encoded_len} bytes, above Chrome's {NM_MAX_OUTBOUND_BYTES}-byte host-to-extension limit"
                    ),
                    "",
                )
                .with_code(BrowserErrorCode::BrowserCommandTooLarge),
            ));
        }

        let (tx, rx) = oneshot::channel();
        let outbound = {
            let mut guard = self.state.write().await;
            if guard.closed {
                return Err(QwenPawError::from(
                    BrowserError::new(ErrorCategory::Reroute, "reroute", "NM bridge is closed")
                        .with_code(BrowserErrorCode::BridgeDisconnected),
                ));
            }
            if !guard.ready {
                return Err(QwenPawError::from(
                    BrowserError::new(ErrorCategory::Reroute, "reroute", "Bridge is not ready")
                        .with_code(BrowserErrorCode::BridgeDisconnected),
                ));
            }
            let Some(outbound) = guard.active.as_ref().map(|a| a.outbound.clone()) else {
                return Err(QwenPawError::from(
                    BrowserError::new(ErrorCategory::Reroute, "reroute", "Bridge is not ready")
                        .with_code(BrowserErrorCode::BridgeDisconnected),
                ));
            };
            guard.pending.insert(req_id, tx);
            outbound
        };

        if outbound.send(envelope).is_err() {
            let mut guard = self.state.write().await;
            guard.pending.remove(&req_id);
            return Err(QwenPawError::from(
                BrowserError::new(
                    ErrorCategory::Reroute,
                    "reroute",
                    "NM bridge local send failed",
                )
                .with_code(BrowserErrorCode::BridgeDisconnected),
            ));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(response))) => {
                if let Some(err_obj) = response.get("error").and_then(Value::as_object) {
                    return Err(QwenPawError::from(BrowserError::fatal(
                        wire_error_message(err_obj),
                        "",
                    )));
                }
                Ok(response.get("result").cloned().unwrap_or_else(|| json!({})))
            }
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(QwenPawError::from(
                BrowserError::new(
                    ErrorCategory::Reroute,
                    "reroute",
                    "Native Messaging bridge disconnected",
                )
                .with_code(BrowserErrorCode::BridgeDisconnected),
            )),
            Err(_) => {
                let mut guard = self.state.write().await;
                guard.pending.remove(&req_id);
                guard.last_error_code = BrowserErrorCode::BridgeRequestTimeout.as_str().to_string();
                guard.last_error_message = format!(
                    "request '{method}' timed out after {}s",
                    timeout.as_secs_f64()
                );
                guard.last_request_timeout_at = Some(Utc::now());
                Err(QwenPawError::from(
                    BrowserError::retryable(
                        format!(
                            "request '{method}' timed out after {}s",
                            timeout.as_secs_f64()
                        ),
                        "",
                    )
                    .with_code(BrowserErrorCode::BridgeRequestTimeout),
                ))
            }
        }
    }

    /// Forward a CDP command to a specific Chrome tab via `cdp.send`.
    pub async fn send_cdp(&self, tab_id: i64, method: &str, params: Value) -> Result<Value> {
        self.request(
            "cdp.send",
            json!({
                "tabId": tab_id,
                "method": method,
                "params": if params.is_object() { params } else { json!({}) },
            }),
            None,
        )
        .await
    }

    /// Discover Chrome tabs via `tabs.list`.
    pub async fn discover_tabs(&self) -> Result<Vec<Value>> {
        let res = self
            .request("tabs.list", json!({ "query": {} }), None)
            .await?;
        Ok(res.as_array().cloned().unwrap_or_default())
    }

    /// Execute one idempotently fingerprinted command via `command.execute`
    /// and record the returned [`CommandReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_command(
        &self,
        session_id: &str,
        command_id: &str,
        command_fingerprint: &str,
        command_type: &str,
        dispatch_context: Value,
        payload: Value,
        timeout: Option<Duration>,
    ) -> Result<CommandExecutionResponse> {
        let sid = required_non_empty(session_id, "sessionId")?;
        let cid = required_non_empty(command_id, "commandId")?;
        let cfp = required_non_empty(command_fingerprint, "commandFingerprint")?;
        let ctype = required_non_empty(command_type, "commandType")?;

        let response = self
            .request(
                "command.execute",
                json!({
                    "sessionId": sid,
                    "commandId": cid,
                    "commandFingerprint": cfp,
                    "commandType": ctype,
                    "dispatchContext": dispatch_context,
                    "payload": payload,
                }),
                timeout,
            )
            .await?;
        let receipt_val = response.get("receipt").cloned().ok_or_else(|| {
            QwenPawError::ExternalService("command.execute response missing receipt".into())
        })?;
        let receipt: CommandReceipt = serde_json::from_value(receipt_val)?;
        {
            let mut guard = self.state.write().await;
            guard.receipts.insert(
                (receipt.session_id.clone(), receipt.command_id.clone()),
                receipt.clone(),
            );
        }
        Ok(CommandExecutionResponse { receipt })
    }

    /// Query read-only status of a previously dispatched command via `command.status`.
    pub async fn query_command_status(
        &self,
        session_id: &str,
        target_command_id: &str,
        target_command_fingerprint: &str,
        timeout: Option<Duration>,
    ) -> Result<CommandStatusResponse> {
        let sid = required_non_empty(session_id, "sessionId")?;
        let cid = required_non_empty(target_command_id, "targetCommandId")?;
        let cfp = required_non_empty(target_command_fingerprint, "targetCommandFingerprint")?;
        let response = self
            .request(
                "command.status",
                json!({
                    "sessionId": sid,
                    "targetCommandId": cid,
                    "targetCommandFingerprint": cfp,
                }),
                timeout,
            )
            .await?;
        let parsed: CommandStatusResponse = serde_json::from_value(response)?;
        if let Some(ref receipt) = parsed.target_receipt {
            let mut guard = self.state.write().await;
            guard.receipts.insert(
                (receipt.session_id.clone(), receipt.command_id.clone()),
                receipt.clone(),
            );
        }
        Ok(parsed)
    }

    /// Look up the last observed receipt cached locally by `(session_id, command_id)`.
    pub async fn cached_receipt(
        &self,
        session_id: &str,
        command_id: &str,
    ) -> Option<CommandReceipt> {
        self.state
            .read()
            .await
            .receipts
            .get(&(session_id.to_string(), command_id.to_string()))
            .cloned()
    }

    /// Return a read-only snapshot of bridge lifecycle state (`NMBridge.snapshot`).
    pub async fn snapshot(&self) -> BridgeSnapshot {
        self.state.read().await.snapshot()
    }

    /// Build `/api/browser/chrome/status` JSON DTO matching `chrome/observe.py`.
    pub async fn connection_status(&self, identity_config: &str) -> ChromeConnectionStatus {
        let snap = self.snapshot().await;
        let contract_health = probe_contract_drift(&snap.extension_contract, &snap.extension_build);
        let connected = snap.connected;
        ChromeConnectionStatus {
            connected,
            connected_since: if connected {
                snap.connected_since
            } else {
                None
            },
            extension_version: if connected {
                snap.extension_version
            } else {
                String::new()
            },
            bridge_lifecycle: BridgeLifecycleView {
                connected,
                connected_since: if connected {
                    snap.connected_since
                } else {
                    None
                },
                last_connected_at: snap.last_connected_at,
                last_disconnected_at: snap.last_disconnected_at,
                last_disconnect_reason: snap.last_disconnect_reason,
                last_error_code: snap.last_error_code,
                last_error_message: snap.last_error_message,
                last_request_timeout_at: snap.last_request_timeout_at,
                reconnect_count: snap.reconnect_count,
            },
            last_extension_disconnect: snap.last_extension_disconnect,
            contract_health,
            last_self_test: snap.last_self_test,
            readiness_state: if connected {
                "ready".to_string()
            } else {
                "blocked".to_string()
            },
            backend: ChromeBackendSummary {
                identity_config: identity_config.to_string(),
                chrome_available: connected,
            },
        }
    }

    /// Run read-only bridge diagnostics matching `POST /api/browser/chrome/self-test`.
    pub async fn run_self_test(&self) -> BridgeSelfTestResult {
        let started = Instant::now();
        let (snap, ws_url) = {
            let guard = self.state.read().await;
            (guard.snapshot(), guard.ws_url.clone())
        };
        let connected = snap.connected;
        let bridge_check = BridgeProbeCheck {
            name: "extension_bridge".to_string(),
            passed: connected,
            status: if connected { "passed" } else { "pending" }.to_string(),
            severity: None,
            code: if connected {
                "bridge_connected"
            } else {
                "bridge_disconnected"
            }
            .to_string(),
            message: if connected {
                "Native Messaging bridge is connected."
            } else {
                "Native Messaging bridge is not connected."
            }
            .to_string(),
            detail: None,
            repair_action: if connected {
                "none"
            } else {
                "reload_extension"
            }
            .to_string(),
            metadata: BTreeMap::from([("ws_url".to_string(), json!(ws_url))]),
        };
        let lifecycle_check = BridgeProbeCheck {
            name: "bridge_lifecycle".to_string(),
            passed: connected,
            status: if connected { "passed" } else { "pending" }.to_string(),
            severity: None,
            code: if connected {
                "bridge_connected"
            } else {
                "bridge_disconnected"
            }
            .to_string(),
            message: if connected {
                "Bridge is connected."
            } else {
                "Bridge is disconnected; wait for reconnect or restart Chrome."
            }
            .to_string(),
            detail: None,
            repair_action: if connected {
                "none"
            } else {
                "wait_or_restart_chrome"
            }
            .to_string(),
            metadata: BTreeMap::from([
                (
                    "last_disconnected_at".to_string(),
                    json!(snap.last_disconnected_at),
                ),
                ("reconnect_count".to_string(), json!(snap.reconnect_count)),
            ]),
        };
        let contract_check = probe_contract_drift(&snap.extension_contract, &snap.extension_build);
        let result = BridgeSelfTestResult {
            status: "pending".to_string(),
            checked_at: Utc::now(),
            duration_ms: (started.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            checks: vec![bridge_check, lifecycle_check, contract_check],
        };
        self.state.write().await.last_self_test = Some(result.clone());
        result
    }

    /// Return the trace response shape matching `GET /api/browser/chrome/traces`.
    pub fn traces(&self, session_id: &str, limit: usize) -> BridgeTraceResponse {
        BridgeTraceResponse {
            session_id: session_id.to_string(),
            limit,
            events: Vec::new(),
            status: "pending".to_string(),
            code: "semantic_control_not_integrated".to_string(),
            message: "Semantic browser trace collection is not integrated yet.".to_string(),
        }
    }

    /// Permanently close the hub and fail all pending requests.
    pub async fn close(&self) {
        let mut guard = self.state.write().await;
        if guard.closed {
            return;
        }
        guard.closed = true;
        guard.mark_not_ready(
            "closed",
            "NM bridge closed",
            BrowserErrorCode::BridgeDisconnected,
        );
        guard.active = None;
    }
}

fn handle_hello_locked(state: &mut HubState, message: &Value) -> Value {
    let entry_id = message
        .get("entryId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let raw_version = message
        .get("protocolVersion")
        .or_else(|| message.get("protocol_version"));

    let actual_version = match raw_version {
        None => Some(1i64),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok())),
    };

    let valid = actual_version.is_some_and(|v| {
        v >= i64::from(MIN_COMPATIBLE_PROTOCOL_VERSION) && v <= i64::from(PROTOCOL_VERSION)
    });

    if !valid {
        let actual_json = actual_version
            .map(|v| json!(v))
            .unwrap_or_else(|| json!(raw_version.map(ToString::to_string).unwrap_or_default()));
        let err = json!({
            "code": BrowserErrorCode::BrowserProtocolVersionMismatch.as_str(),
            "expected_min_protocol_version": MIN_COMPATIBLE_PROTOCOL_VERSION,
            "expected_protocol_version": PROTOCOL_VERSION,
            "actual_protocol_version": actual_json,
        });
        state.protocol_error = Some(err.clone());
        state.mark_not_ready(
            "protocol_error",
            "Native Messaging bridge rejected hello",
            BrowserErrorCode::BrowserProtocolVersionMismatch,
        );
        return json!({
            "type": "hello_ack",
            "status": "error",
            "entryId": entry_id,
            "code": BrowserErrorCode::BrowserProtocolVersionMismatch.as_str(),
            "expected_min_protocol_version": MIN_COMPATIBLE_PROTOCOL_VERSION,
            "expected_protocol_version": PROTOCOL_VERSION,
            "actual_protocol_version": actual_json,
        });
    }

    state.protocol_error = None;
    state.update_extension_meta(message);
    json!({
        "type": "hello_ack",
        "status": "ok",
        "entryId": entry_id,
        "protocolVersion": PROTOCOL_VERSION,
    })
}

fn probe_contract_drift(
    contract: &BTreeMap<String, Value>,
    build: &BTreeMap<String, Value>,
) -> BridgeProbeCheck {
    let expected = contract_snapshot();
    if contract.is_empty() {
        let detail = "Plugin did not report contract fields.".to_string();
        return BridgeProbeCheck {
            name: "contract_drift".to_string(),
            passed: true,
            status: "passed".to_string(),
            severity: Some("warn".to_string()),
            code: "contract_not_reported".to_string(),
            message: detail.clone(),
            detail: Some(detail),
            repair_action: "reload_or_update_extension".to_string(),
            metadata: BTreeMap::from([(
                "missing_keys".to_string(),
                json!(expected.keys().cloned().collect::<Vec<_>>()),
            )]),
        };
    }

    let missing_keys: Vec<String> = expected
        .keys()
        .filter(|k| !contract.contains_key(*k))
        .cloned()
        .collect();
    let mut mismatches: Vec<String> = expected
        .iter()
        .filter_map(|(k, v)| {
            let actual = contract.get(k)?;
            if actual != v {
                Some(format!("{k}: core={v} plugin={actual}"))
            } else {
                None
            }
        })
        .collect();

    if let Some(proto_val) = contract.get("protocolVersion") {
        if let Some(proto_num) = proto_val.as_i64() {
            if proto_num < i64::from(MIN_COMPATIBLE_PROTOCOL_VERSION) {
                mismatches.push(format!(
                    "protocolVersion: plugin={proto_num} is below minimum {MIN_COMPATIBLE_PROTOCOL_VERSION}"
                ));
            }
        }
    }

    if !mismatches.is_empty() {
        let detail = mismatches.join("; ");
        return BridgeProbeCheck {
            name: "contract_drift".to_string(),
            passed: false,
            status: "failed".to_string(),
            severity: Some("error".to_string()),
            code: "contract_mismatch".to_string(),
            message: detail.clone(),
            detail: Some(detail),
            repair_action: "update_extension".to_string(),
            metadata: BTreeMap::from([("missing_keys".to_string(), json!(missing_keys))]),
        };
    }

    let built_at = build
        .get("builtAt")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let mut warnings = Vec::new();
    if !missing_keys.is_empty() {
        warnings.push(format!(
            "Plugin contract is missing keys: {}",
            missing_keys.join(", ")
        ));
    }
    if !built_at.is_empty() && built_at.as_str() < MIN_HEALTHY_PLUGIN_BUILD {
        warnings.push(format!(
            "Plugin build {built_at} is older than {MIN_HEALTHY_PLUGIN_BUILD}"
        ));
    }
    let has_warnings = !warnings.is_empty();
    let detail = if has_warnings {
        warnings.join("; ")
    } else {
        "Plugin contract matches core.".to_string()
    };
    BridgeProbeCheck {
        name: "contract_drift".to_string(),
        passed: true,
        status: "passed".to_string(),
        severity: Some(if has_warnings { "warn" } else { "none" }.to_string()),
        code: if has_warnings {
            "contract_warning"
        } else {
            "contract_match"
        }
        .to_string(),
        message: detail.clone(),
        detail: Some(detail),
        repair_action: if has_warnings {
            "reload_or_update_extension"
        } else {
            "none"
        }
        .to_string(),
        metadata: BTreeMap::from([
            ("missing_keys".to_string(), json!(missing_keys)),
            ("built_at".to_string(), json!(built_at)),
        ]),
    }
}

fn required_non_empty(value: &str, field: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(QwenPawError::ExternalService(format!(
            "{field} is required"
        )));
    }
    Ok(trimmed.to_string())
}

fn wire_error_message(err_obj: &serde_json::Map<String, Value>) -> String {
    err_obj
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| Value::Object(err_obj.clone()).to_string())
}

fn generate_bridge_token() -> String {
    let mut raw = [0u8; 32];
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    raw[..16].copy_from_slice(a.as_bytes());
    raw[16..].copy_from_slice(b.as_bytes());
    URL_SAFE_NO_PAD.encode(raw)
}

fn read_token_from_disk(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let parsed: Value = serde_json::from_str(&content).ok()?;
    let token = parsed.get("token")?.as_str()?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn write_bridge_config_atomic(path: &Path, ws_url: &str, token: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let body = serde_json::to_string_pretty(&json!({
        "ws_url": ws_url,
        "token": token,
    }))?;
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    std::fs::write(&tmp, body.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
