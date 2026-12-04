//! Remote-access Platform Relay binary framing, enrollment state, and outbound
//! WebSocket/HTTP operation dispatcher.
//!
//! Mirrors `src/qwenpaw/remote_access/{protocol,enrollment,connection,operation_dispatcher}.py`.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::json::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

pub const RELAY_PROTOCOL_VERSION: u32 = 1;
pub const MAX_RELAY_HEADER_BYTES: usize = 64 * 1024;
pub const CONSOLE_REQUEST_OP: &str = "console.request";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayFrameType {
    Hello,
    Open,
    Data,
    End,
    ResultMeta,
    Cancel,
    Error,
    Ping,
    Pong,
    SessionEvent,
    EventAck,
    Resume,
    WindowUpdate,
}

/// One multiplexed Relay frame: 4-byte big-endian header len + JSON header + payload.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayFrame {
    pub version: u32,
    pub frame_type: RelayFrameType,
    pub stream_id: Option<String>,
    pub request_id: Option<String>,
    pub sequence: Option<u64>,
    pub metadata: BTreeMap<String, Value>,
    pub payload: Vec<u8>,
}

impl RelayFrame {
    pub fn new(frame_type: RelayFrameType) -> Self {
        Self {
            version: RELAY_PROTOCOL_VERSION,
            frame_type,
            stream_id: None,
            request_id: None,
            sequence: None,
            metadata: BTreeMap::new(),
            payload: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != RELAY_PROTOCOL_VERSION {
            return Err(QwenPawError::Validation(format!(
                "Unsupported Relay protocol version: {}",
                self.version
            )));
        }
        let needs_stream = matches!(
            self.frame_type,
            RelayFrameType::Open
                | RelayFrameType::Data
                | RelayFrameType::End
                | RelayFrameType::ResultMeta
                | RelayFrameType::Cancel
                | RelayFrameType::Error
                | RelayFrameType::WindowUpdate
        );
        if needs_stream && self.stream_id.as_deref().is_none_or(str::is_empty) {
            return Err(QwenPawError::Validation(format!(
                "{:?} frame requires stream_id",
                self.frame_type
            )));
        }
        if self.frame_type == RelayFrameType::Open {
            if self.request_id.as_deref().is_none_or(str::is_empty) {
                return Err(QwenPawError::Validation(
                    "Open frame requires request_id".to_string(),
                ));
            }
            let op = self.metadata.get("operation_id").and_then(Value::as_str);
            if op != Some(CONSOLE_REQUEST_OP) {
                return Err(QwenPawError::Validation(
                    "Open frame operation_id must be 'console.request'".to_string(),
                ));
            }
            let sv = self
                .metadata
                .get("schema_version")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if sv < 1 {
                return Err(QwenPawError::Validation(
                    "Open frame schema_version is invalid".to_string(),
                ));
            }
        }
        if self.frame_type == RelayFrameType::SessionEvent {
            for req_key in ["session_id", "session_revision", "event_id", "event_type"] {
                if !self.metadata.contains_key(req_key) {
                    return Err(QwenPawError::Validation(format!(
                        "Session event is missing: {req_key}"
                    )));
                }
            }
            if self.sequence.is_none() {
                return Err(QwenPawError::Validation(
                    "Session event is missing: sequence".to_string(),
                ));
            }
        }
        if self.frame_type == RelayFrameType::EventAck
            && (self.sequence.is_none() || !self.metadata.contains_key("session_id"))
        {
            return Err(QwenPawError::Validation(
                "Event acknowledgement requires session_id and sequence".to_string(),
            ));
        }
        Ok(())
    }
}

/// Encode a [`RelayFrame`] matching `src/qwenpaw/remote_access/protocol.py::encode_frame`.
pub fn encode_frame(frame: &RelayFrame) -> Result<Vec<u8>> {
    frame.validate()?;
    let mut header = Map::new();
    header.insert("v".to_string(), json!(frame.version));
    header.insert("type".to_string(), serde_json::to_value(frame.frame_type)?);
    if let Some(ref s) = frame.stream_id {
        header.insert("stream_id".to_string(), Value::String(s.clone()));
    }
    if let Some(ref r) = frame.request_id {
        header.insert("request_id".to_string(), Value::String(r.clone()));
    }
    if let Some(seq) = frame.sequence {
        header.insert("sequence".to_string(), json!(seq));
    }
    if !frame.metadata.is_empty() {
        header.insert(
            "metadata".to_string(),
            serde_json::to_value(&frame.metadata)?,
        );
    }
    let header_bytes = serde_json::to_vec(&Value::Object(header))?;
    if header_bytes.len() > MAX_RELAY_HEADER_BYTES {
        return Err(QwenPawError::Validation(
            "Relay frame header is too large".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(4 + header_bytes.len() + frame.payload.len());
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decode and validate one complete binary [`RelayFrame`].
pub fn decode_frame(raw: &[u8]) -> Result<RelayFrame> {
    if raw.len() < 4 {
        return Err(QwenPawError::Validation(
            "Relay frame is missing its header length".to_string(),
        ));
    }
    let header_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if header_len == 0 || header_len > MAX_RELAY_HEADER_BYTES {
        return Err(QwenPawError::Validation(
            "Relay frame header length is invalid".to_string(),
        ));
    }
    let header_end = 4 + header_len;
    if raw.len() < header_end {
        return Err(QwenPawError::Validation(
            "Relay frame header is truncated".to_string(),
        ));
    }
    let header_val: Value = serde_json::from_slice(&raw[4..header_end]).map_err(|_| {
        QwenPawError::Validation("Relay frame header is not valid JSON".to_string())
    })?;
    let obj = header_val
        .as_object()
        .ok_or_else(|| QwenPawError::Validation("Relay frame header must be an object".into()))?;
    let version = obj.get("v").and_then(Value::as_u64).unwrap_or(0) as u32;
    let frame_type: RelayFrameType = obj
        .get("type")
        .cloned()
        .ok_or_else(|| QwenPawError::Validation("Relay frame type is unsupported".into()))
        .and_then(|v| {
            serde_json::from_value(v)
                .map_err(|_| QwenPawError::Validation("Relay frame type is unsupported".into()))
        })?;
    let stream_id = obj
        .get("stream_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let request_id = obj
        .get("request_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let sequence = obj.get("sequence").and_then(Value::as_u64);
    let metadata: BTreeMap<String, Value> = match obj.get("metadata") {
        Some(m) => serde_json::from_value(m.clone()).map_err(|_| {
            QwenPawError::Validation("Relay frame metadata must be an object".to_string())
        })?,
        None => BTreeMap::new(),
    };
    let frame = RelayFrame {
        version,
        frame_type,
        stream_id,
        request_id,
        sequence,
        metadata,
        payload: raw[header_end..].to_vec(),
    };
    frame.validate()?;
    Ok(frame)
}

// ---------------------------------------------------------------------------
// Config, Enrollment, and Operation Dispatch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAccessConfig {
    pub platform_url: String,
    pub node_name: String,
    pub reconnect_delay_ms: u64,
    pub heartbeat_interval_secs: u64,
}

impl Default for RemoteAccessConfig {
    fn default() -> Self {
        Self {
            platform_url: String::new(),
            node_name: "qwenpaw-node".to_string(),
            reconnect_delay_ms: 2_000,
            heartbeat_interval_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentState {
    pub status: String,
    pub platform_url: Option<String>,
    pub qwenpaw_id: Option<String>,
    pub name: Option<String>,
    pub authorization_url: Option<String>,
    pub node_id: Option<String>,
    pub account_id: Option<String>,
    pub account_name: Option<String>,
    pub logged_in: bool,
}

impl Default for EnrollmentState {
    fn default() -> Self {
        Self {
            status: "not_connected".to_string(),
            platform_url: None,
            qwenpaw_id: None,
            name: None,
            authorization_url: None,
            node_id: None,
            account_id: None,
            account_name: None,
            logged_in: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOperation {
    pub request_id: String,
    pub stream_id: String,
    pub operation_id: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOperationResult {
    pub request_id: String,
    pub stream_id: String,
    pub status_code: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default)]
    pub error: Option<String>,
}

#[async_trait]
pub trait RemoteOperationHandler: Send + Sync {
    async fn handle(&self, op: RemoteOperation) -> Result<RemoteOperationResult>;
}

/// Outbound relay connection, enrollment state store, and operation dispatcher.
pub struct PlatformRuntimeConnection {
    config: RemoteAccessConfig,
    state_path: Option<PathBuf>,
    state: Mutex<EnrollmentState>,
    handler: Arc<dyn RemoteOperationHandler>,
}

impl PlatformRuntimeConnection {
    pub fn new(
        config: RemoteAccessConfig,
        state_path: Option<PathBuf>,
        handler: Arc<dyn RemoteOperationHandler>,
    ) -> Result<Self> {
        let initial = match &state_path {
            Some(p) if p.is_file() => {
                let raw = fs::read_to_string(p)?;
                serde_json::from_str::<EnrollmentState>(&raw).unwrap_or(EnrollmentState {
                    status: "recovery_required".to_string(),
                    ..EnrollmentState::default()
                })
            }
            _ => EnrollmentState::default(),
        };
        Ok(Self {
            config,
            state_path,
            state: Mutex::new(initial),
            handler,
        })
    }

    pub fn config(&self) -> &RemoteAccessConfig {
        &self.config
    }

    pub fn state_path(&self) -> Option<&Path> {
        self.state_path.as_deref()
    }

    pub fn status(&self) -> EnrollmentState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn persist_state(&self, state: &EnrollmentState) -> Result<()> {
        if let Some(ref p) = self.state_path {
            write_json_atomic(p, state, Some(0o600))?;
        }
        Ok(())
    }

    /// Begin PKCE-style node enrollment pairing and return pending authorization state.
    pub fn start_enrollment(
        &self,
        platform_url: &str,
        node_name: &str,
        callback_origin: &str,
    ) -> Result<EnrollmentState> {
        let state_token = Uuid::new_v4().simple().to_string();
        let auth_url = format!(
            "{}/oauth/authorize?state={state_token}&redirect_uri={}/api/remote-access/callback",
            platform_url.trim_end_matches('/'),
            callback_origin.trim_end_matches('/')
        );
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.status = "authorization_pending".to_string();
        guard.platform_url = Some(platform_url.to_string());
        guard.name = Some(node_name.to_string());
        guard.authorization_url = Some(auth_url);
        let snap = guard.clone();
        self.persist_state(&snap)?;
        Ok(snap)
    }

    /// Finalize enrollment with account & node identifiers.
    pub fn complete_enrollment(
        &self,
        node_id: &str,
        account_id: &str,
        account_name: &str,
    ) -> Result<EnrollmentState> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.status = "connected".to_string();
        guard.node_id = Some(node_id.to_string());
        guard.account_id = Some(account_id.to_string());
        guard.account_name = Some(account_name.to_string());
        guard.authorization_url = None;
        guard.logged_in = true;
        let snap = guard.clone();
        self.persist_state(&snap)?;
        Ok(snap)
    }

    /// Clear enrollment state and disconnect node binding.
    pub fn disconnect(&self) -> Result<EnrollmentState> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = EnrollmentState::default();
        let snap = guard.clone();
        self.persist_state(&snap)?;
        Ok(snap)
    }

    /// Dispatch one decoded inbound [`RelayFrame`] into outbound response frames.
    pub async fn dispatch_frame(&self, frame: RelayFrame) -> Result<Vec<RelayFrame>> {
        match frame.frame_type {
            RelayFrameType::Ping => {
                let mut pong = RelayFrame::new(RelayFrameType::Pong);
                pong.sequence = frame.sequence;
                Ok(vec![pong])
            }
            RelayFrameType::Open => {
                let stream_id = frame.stream_id.clone().unwrap_or_default();
                let request_id = frame.request_id.clone().unwrap_or_default();
                let operation_id = frame
                    .metadata
                    .get("operation_id")
                    .and_then(Value::as_str)
                    .unwrap_or(CONSOLE_REQUEST_OP)
                    .to_string();
                let method = frame
                    .metadata
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_string();
                let path = frame
                    .metadata
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or("/")
                    .to_string();
                let headers: BTreeMap<String, String> = frame
                    .metadata
                    .get("headers")
                    .and_then(Value::as_object)
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();

                let op = RemoteOperation {
                    request_id: request_id.clone(),
                    stream_id: stream_id.clone(),
                    operation_id,
                    method,
                    path,
                    headers,
                    body: frame.payload,
                };

                match self.handler.handle(op).await {
                    Ok(res) => {
                        let mut meta = RelayFrame::new(RelayFrameType::ResultMeta);
                        meta.stream_id = Some(stream_id.clone());
                        meta.request_id = Some(request_id.clone());
                        meta.metadata
                            .insert("status_code".to_string(), json!(res.status_code));
                        if !res.headers.is_empty() {
                            meta.metadata
                                .insert("headers".to_string(), serde_json::to_value(&res.headers)?);
                        }
                        let mut out = vec![meta];
                        if !res.body.is_empty() {
                            let mut data = RelayFrame::new(RelayFrameType::Data);
                            data.stream_id = Some(stream_id.clone());
                            data.request_id = Some(request_id.clone());
                            data.payload = res.body;
                            out.push(data);
                        }
                        let mut end = RelayFrame::new(RelayFrameType::End);
                        end.stream_id = Some(stream_id);
                        end.request_id = Some(request_id);
                        out.push(end);
                        Ok(out)
                    }
                    Err(err) => {
                        let mut err_frame = RelayFrame::new(RelayFrameType::Error);
                        err_frame.stream_id = Some(stream_id);
                        err_frame.request_id = Some(request_id);
                        err_frame
                            .metadata
                            .insert("message".to_string(), Value::String(err.to_string()));
                        Ok(vec![err_frame])
                    }
                }
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Connect to a Relay WebSocket endpoint, send `Hello`, and process binary
    /// frames until the peer closes the connection.
    pub async fn run_ws_session(&self, ws_url: &str) -> Result<usize> {
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("Relay WS connect failed: {e}")))?;

        let mut hello = RelayFrame::new(RelayFrameType::Hello);
        hello.metadata.insert(
            "node_name".to_string(),
            Value::String(self.config.node_name.clone()),
        );
        if let Some(node_id) = self.status().node_id {
            hello
                .metadata
                .insert("node_id".to_string(), Value::String(node_id));
        }
        ws.send(WsMessage::Binary(encode_frame(&hello)?))
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("Relay WS hello failed: {e}")))?;

        let mut processed = 0usize;
        while let Some(msg) = ws.next().await {
            let msg = msg
                .map_err(|e| QwenPawError::ExternalService(format!("Relay WS read error: {e}")))?;
            match msg {
                WsMessage::Binary(bin) => {
                    let frame = decode_frame(&bin)?;
                    processed += 1;
                    let responses = self.dispatch_frame(frame).await?;
                    for r in responses {
                        ws.send(WsMessage::Binary(encode_frame(&r)?))
                            .await
                            .map_err(|e| {
                                QwenPawError::ExternalService(format!("Relay WS send error: {e}"))
                            })?;
                    }
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        Ok(processed)
    }
}
