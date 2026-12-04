//! Model Context Protocol (MCP) schemas, transports (`streamable_http`, `sse`,
//! EscapeScan-safe `stdio` over `qwenpaw_sandbox::ProcessSpawner`), access
//! policy evaluator, OAuth status state, and `McpManager`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use qwenpaw_sandbox::{InteractiveProcess, PortablePtySpawner, ProcessSpawner, SpawnSpec};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_HTTP_TIMEOUT_SECS: f64 = 30.0;

/// MCP client transport kind (`stdio | streamable_http | sse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    #[default]
    Stdio,
    StreamableHttp,
    Sse,
}

/// Access policy effect (`allow | ask | deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAccessEffect {
    Allow,
    Ask,
    #[default]
    Deny,
}

/// Summarised OAuth token status (`MCPClientOAuthStatus`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct McpClientOAuthStatus {
    #[serde(default)]
    pub authorized: bool,
    #[serde(default)]
    pub expires_at: f64,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub can_revoke: bool,
}

/// Small access policy summary (`MCPAccessSummary`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAccessSummary {
    #[serde(default)]
    pub default_effect: McpAccessEffect,
    #[serde(default)]
    pub overrides_count: usize,
}

/// MCP client API representation (`MCPClientInfo`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpClientInfo {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub transport: McpTransport,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub http_timeout: Option<f64>,
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    #[serde(default)]
    pub oauth_status: Option<McpClientOAuthStatus>,
    #[serde(default)]
    pub access_summary: McpAccessSummary,
}

/// Request payload for creating an MCP client (`MCPClientCreateRequest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpClientCreateRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub transport: McpTransport,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub http_timeout: Option<f64>,
    #[serde(default)]
    pub tools: Option<Vec<String>>,
}

fn default_true() -> bool {
    true
}

/// Partial update payload for an MCP client (`MCPClientUpdateRequest`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct McpClientUpdateRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub transport: Option<McpTransport>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub http_timeout: Option<f64>,
    #[serde(default)]
    pub tools: Option<Option<Vec<String>>>,
}

/// Access rule for one MCP source/subject tuple (`MCPAccessRule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAccessRule {
    #[serde(default = "default_channel")]
    pub source_type: String,
    #[serde(default = "default_console")]
    pub source_value: String,
    #[serde(default = "default_all")]
    pub subject_type: String,
    #[serde(default)]
    pub subject_value: String,
    pub effect: McpAccessEffect,
}

fn default_channel() -> String {
    "channel".to_string()
}
fn default_console() -> String {
    "console".to_string()
}
fn default_all() -> String {
    "all".to_string()
}

/// Selectable principal option (`MCPAccessPrincipalOption`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAccessPrincipalOption {
    #[serde(default = "default_channel")]
    pub source_type: String,
    pub source_value: String,
    #[serde(default = "default_user")]
    pub subject_type: String,
    pub subject_value: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub chat_name: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
}

fn default_user() -> String {
    "user".to_string()
}

/// Per-tool default policy (`MCPToolDefaultPolicy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDefaultPolicy {
    pub tool_name: String,
    pub effect: McpAccessEffect,
}

/// Per-source/per-subject/per-tool override (`MCPToolAccessOverride`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolAccessOverride {
    #[serde(default = "default_channel")]
    pub source_type: String,
    #[serde(default = "default_console")]
    pub source_value: String,
    #[serde(default = "default_all")]
    pub subject_type: String,
    #[serde(default)]
    pub subject_value: String,
    pub effect: McpAccessEffect,
    pub tool_name: String,
}

/// Full MCP access policy payload (`MCPAccessPolicy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAccessPolicy {
    #[serde(default)]
    pub default_effect: McpAccessEffect,
    #[serde(default)]
    pub client_overrides: Vec<McpAccessRule>,
    #[serde(default)]
    pub tool_defaults: Vec<McpToolDefaultPolicy>,
    #[serde(default)]
    pub tool_overrides: Vec<McpToolAccessOverride>,
    #[serde(default)]
    pub unmanaged_rules_count: usize,
}

impl McpAccessPolicy {
    pub fn summary(&self) -> McpAccessSummary {
        McpAccessSummary {
            default_effect: self.default_effect,
            overrides_count: self.client_overrides.len()
                + self.tool_defaults.len()
                + self.tool_overrides.len(),
        }
    }

    /// Evaluate effective policy with most-specific precedence:
    /// tool+user -> tool+all -> tool_default -> client+user -> client+all -> default_effect.
    pub fn evaluate(
        &self,
        tool_name: &str,
        source_value: &str,
        subject_value: Option<&str>,
    ) -> McpAccessEffect {
        if let Some(subj) = subject_value {
            if let Some(rule) = self.tool_overrides.iter().find(|r| {
                r.tool_name == tool_name
                    && r.source_value == source_value
                    && r.subject_type == "user"
                    && r.subject_value == subj
            }) {
                return rule.effect;
            }
        }
        if let Some(rule) = self.tool_overrides.iter().find(|r| {
            r.tool_name == tool_name && r.source_value == source_value && r.subject_type == "all"
        }) {
            return rule.effect;
        }
        if let Some(td) = self.tool_defaults.iter().find(|d| d.tool_name == tool_name) {
            return td.effect;
        }
        if let Some(subj) = subject_value {
            if let Some(rule) = self.client_overrides.iter().find(|r| {
                r.source_value == source_value
                    && r.subject_type == "user"
                    && r.subject_value == subj
            }) {
                return rule.effect;
            }
        }
        if let Some(rule) = self
            .client_overrides
            .iter()
            .find(|r| r.source_value == source_value && r.subject_type == "all")
        {
            return rule.effect;
        }
        self.default_effect
    }
}

/// MCP tool descriptor (`MCPToolInfo`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub input_schema: BTreeMap<String, Value>,
}

/// Unified async MCP client trait (contract from #13).
#[async_trait]
pub trait McpClient: Send + Sync {
    async fn initialize(&self) -> Result<Value>;
    async fn list_tools(&self) -> Result<Vec<McpToolInfo>>;
    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value>;
    async fn close(&self) -> Result<()>;
}

/// MCP Streamable HTTP JSON-RPC 2.0 client (supports JSON and SSE responses).
pub struct StreamableHttpMcpClient {
    url: String,
    headers: BTreeMap<String, String>,
    http: reqwest::Client,
    session_id: RwLock<Option<String>>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for StreamableHttpMcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamableHttpMcpClient")
            .field("url", &self.url)
            .finish()
    }
}

impl StreamableHttpMcpClient {
    pub fn new(
        url: impl Into<String>,
        headers: BTreeMap<String, String>,
        timeout_secs: Option<f64>,
    ) -> Result<Self> {
        let timeout = Duration::from_secs_f64(
            timeout_secs
                .filter(|t| t.is_finite() && *t > 0.0)
                .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS),
        );
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("MCP HTTP client error: {e}")))?;
        Ok(Self {
            url: url.into(),
            headers,
            http,
            session_id: RwLock::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut req = self
            .http
            .post(&self.url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .json(&payload);
        for (k, v) in &self.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(sid) = self.session_id.read().await.as_deref() {
            req = req.header("Mcp-Session-Id", sid);
        }

        let resp = req.send().await.map_err(|e| {
            QwenPawError::ExternalService(format!("MCP HTTP request '{method}' failed: {e}"))
        })?;
        if let Some(sid_hdr) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            *self.session_id.write().await = Some(sid_hdr.to_string());
        }
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body_text = resp.text().await.map_err(|e| {
            QwenPawError::ExternalService(format!("MCP HTTP response read failed: {e}"))
        })?;
        if !status.is_success() {
            return Err(QwenPawError::ExternalService(format!(
                "MCP HTTP {status} on '{method}': {body_text}"
            )));
        }
        let envelope = if content_type.contains("text/event-stream") {
            extract_sse_jsonrpc(&body_text, Some(id))?
        } else {
            serde_json::from_str::<Value>(&body_text)?
        };
        unwrap_jsonrpc_result(envelope)
    }
}

#[async_trait]
impl McpClient for StreamableHttpMcpClient {
    async fn initialize(&self) -> Result<Value> {
        self.rpc(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "qwenpaw-rust", "version": "0.1.0" }
            }),
        )
        .await
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>> {
        let result = self.rpc("tools/list", json!({})).await?;
        parse_tools_list(&result)
    }

    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        self.rpc(
            "tools/call",
            json!({
                "name": name,
                "arguments": if arguments.is_object() { arguments } else { json!({}) },
            }),
        )
        .await
    }

    async fn close(&self) -> Result<()> {
        *self.session_id.write().await = None;
        Ok(())
    }
}

/// MCP SSE transport client (`sse`) with endpoint discovery + JSON-RPC POST.
pub struct SseMcpClient {
    base_url: String,
    post_url: RwLock<Option<String>>,
    headers: BTreeMap<String, String>,
    http: reqwest::Client,
    next_id: AtomicU64,
}

impl std::fmt::Debug for SseMcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseMcpClient")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl SseMcpClient {
    pub fn new(
        url: impl Into<String>,
        headers: BTreeMap<String, String>,
        timeout_secs: Option<f64>,
    ) -> Result<Self> {
        let timeout = Duration::from_secs_f64(
            timeout_secs
                .filter(|t| t.is_finite() && *t > 0.0)
                .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS),
        );
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("MCP SSE client error: {e}")))?;
        Ok(Self {
            base_url: url.into(),
            post_url: RwLock::new(None),
            headers,
            http,
            next_id: AtomicU64::new(1),
        })
    }

    /// Set or override the message POST endpoint URL (bypassing `GET` SSE discovery).
    pub async fn set_post_endpoint(&self, endpoint: impl Into<String>) {
        *self.post_url.write().await = Some(endpoint.into());
    }

    async fn resolve_post_url(&self) -> Result<String> {
        if let Some(existing) = self.post_url.read().await.clone() {
            return Ok(existing);
        }
        let mut req = self
            .http
            .get(&self.base_url)
            .header("Accept", "text/event-stream");
        for (k, v) in &self.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    if let Some(ep) = extract_sse_endpoint(&self.base_url, &text) {
                        *self.post_url.write().await = Some(ep.clone());
                        return Ok(ep);
                    }
                }
            }
        }
        Ok(self.base_url.clone())
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let target = self.resolve_post_url().await?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut req = self
            .http
            .post(&target)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .json(&payload);
        for (k, v) in &self.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req.send().await.map_err(|e| {
            QwenPawError::ExternalService(format!("MCP SSE POST '{method}' failed: {e}"))
        })?;
        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body = resp
            .text()
            .await
            .map_err(|e| QwenPawError::ExternalService(format!("MCP SSE read failed: {e}")))?;
        if !status.is_success() {
            return Err(QwenPawError::ExternalService(format!(
                "MCP SSE {status} on '{method}': {body}"
            )));
        }
        let envelope = if ct.contains("text/event-stream") || body.contains("data:") {
            extract_sse_jsonrpc(&body, Some(id))?
        } else {
            serde_json::from_str::<Value>(&body)?
        };
        unwrap_jsonrpc_result(envelope)
    }
}

#[async_trait]
impl McpClient for SseMcpClient {
    async fn initialize(&self) -> Result<Value> {
        self.rpc(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "qwenpaw-rust", "version": "0.1.0" }
            }),
        )
        .await
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>> {
        let result = self.rpc("tools/list", json!({})).await?;
        parse_tools_list(&result)
    }

    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        self.rpc(
            "tools/call",
            json!({
                "name": name,
                "arguments": if arguments.is_object() { arguments } else { json!({}) },
            }),
        )
        .await
    }

    async fn close(&self) -> Result<()> {
        *self.post_url.write().await = None;
        Ok(())
    }
}

/// EscapeScan-safe stdio JSON-RPC 2.0 MCP client backed by [`ProcessSpawner`].
pub struct StdioMcpClient {
    spec: SpawnSpec,
    spawner: Arc<dyn ProcessSpawner>,
    process: Arc<Mutex<Option<Box<dyn InteractiveProcess>>>>,
    read_buffer: Arc<Mutex<String>>,
    next_id: AtomicU64,
    rpc_timeout: Duration,
}

impl std::fmt::Debug for StdioMcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioMcpClient")
            .field("program", &self.spec.program)
            .field("args", &self.spec.args)
            .finish()
    }
}

impl StdioMcpClient {
    pub fn new(spec: SpawnSpec, spawner: Arc<dyn ProcessSpawner>) -> Self {
        let timeout_ms = spec.timeout_ms.max(1_000);
        Self {
            spec,
            spawner,
            process: Arc::new(Mutex::new(None)),
            read_buffer: Arc::new(Mutex::new(String::new())),
            next_id: AtomicU64::new(1),
            rpc_timeout: Duration::from_millis(timeout_ms),
        }
    }

    async fn ensure_spawned(&self) -> Result<()> {
        let mut guard = self.process.lock().await;
        if guard.is_none() {
            let child = self
                .spawner
                .spawn_interactive(self.spec.clone(), 160, 40)
                .await?;
            *guard = Some(child);
        }
        Ok(())
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        self.ensure_spawned().await?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload)?;
        line.push('\n');

        let proc_arc = Arc::clone(&self.process);
        let buf_arc = Arc::clone(&self.read_buffer);
        let timeout = self.rpc_timeout;

        let deadline = tokio::time::Instant::now() + timeout;
        {
            let mut guard = proc_arc.lock().await;
            let child = guard.as_mut().ok_or_else(|| {
                QwenPawError::ExternalService("stdio MCP process is not running".into())
            })?;
            child.write(line.as_bytes())?;
        }

        loop {
            if let Some(found) = take_matching_jsonrpc(&mut *buf_arc.lock().await, id) {
                return unwrap_jsonrpc_result(found);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(QwenPawError::ExternalService(format!(
                    "stdio MCP request '{method}' timed out after {}ms",
                    timeout.as_millis()
                )));
            }
            let remaining = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_millis(200));

            let proc_clone = Arc::clone(&proc_arc);
            let chunk = tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
                let mut guard = proc_clone.blocking_lock();
                let Some(child) = guard.as_mut() else {
                    return Ok(None);
                };
                child.read_chunk_timeout(remaining)
            })
            .await
            .map_err(|e| {
                QwenPawError::ExternalService(format!("stdio MCP read join failed: {e}"))
            })??;

            match chunk {
                Some(bytes) if !bytes.is_empty() => {
                    let text = String::from_utf8_lossy(&bytes);
                    buf_arc.lock().await.push_str(&text);
                }
                Some(_) => {
                    // Timeout tick without bytes; loop until overall deadline.
                }
                None => {
                    if let Some(found) = take_matching_jsonrpc(&mut *buf_arc.lock().await, id) {
                        return unwrap_jsonrpc_result(found);
                    }
                    return Err(QwenPawError::ExternalService(format!(
                        "stdio MCP server closed EOF while waiting for '{method}'"
                    )));
                }
            }
        }
    }
}

#[async_trait]
impl McpClient for StdioMcpClient {
    async fn initialize(&self) -> Result<Value> {
        self.rpc(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "qwenpaw-rust", "version": "0.1.0" }
            }),
        )
        .await
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>> {
        let result = self.rpc("tools/list", json!({})).await?;
        parse_tools_list(&result)
    }

    async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        self.rpc(
            "tools/call",
            json!({
                "name": name,
                "arguments": if arguments.is_object() { arguments } else { json!({}) },
            }),
        )
        .await
    }

    async fn close(&self) -> Result<()> {
        let mut guard = self.process.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
        }
        self.read_buffer.lock().await.clear();
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedMcpState {
    #[serde(default)]
    clients: BTreeMap<String, McpClientInfo>,
    #[serde(default)]
    policies: BTreeMap<String, McpAccessPolicy>,
}

/// Pending OAuth authorization transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOAuthFlow {
    pub state_token: String,
    pub client_key: String,
    pub scope: String,
    pub created_at: DateTime<Utc>,
}

/// Central MCP client registry, access policy enforcer, and OAuth state manager.
pub struct McpManager {
    state_path: Option<PathBuf>,
    spawner: Arc<dyn ProcessSpawner>,
    clients: RwLock<BTreeMap<String, McpClientInfo>>,
    policies: RwLock<BTreeMap<String, McpAccessPolicy>>,
    live: RwLock<HashMap<String, Arc<dyn McpClient>>>,
    pending_oauth: RwLock<HashMap<String, PendingOAuthFlow>>,
}

impl std::fmt::Debug for McpManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpManager")
            .field("state_path", &self.state_path)
            .finish()
    }
}

impl Default for McpManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl McpManager {
    pub fn new(state_path: Option<PathBuf>) -> Self {
        Self::with_spawner(state_path, Arc::new(PortablePtySpawner::new()))
    }

    pub fn with_spawner(state_path: Option<PathBuf>, spawner: Arc<dyn ProcessSpawner>) -> Self {
        let persisted = state_path
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<PersistedMcpState>(&s).ok())
            .unwrap_or_default();
        Self {
            state_path,
            spawner,
            clients: RwLock::new(persisted.clients),
            policies: RwLock::new(persisted.policies),
            live: RwLock::new(HashMap::new()),
            pending_oauth: RwLock::new(HashMap::new()),
        }
    }

    pub async fn list_clients(&self) -> Vec<McpClientInfo> {
        self.clients.read().await.values().cloned().collect()
    }

    pub async fn get_client(&self, key: &str) -> Option<McpClientInfo> {
        self.clients.read().await.get(key).cloned()
    }

    pub async fn create_client(
        &self,
        key: impl Into<String>,
        req: McpClientCreateRequest,
    ) -> Result<McpClientInfo> {
        let key = key.into().trim().to_string();
        if key.is_empty() {
            return Err(QwenPawError::Config(
                "MCP client key must not be empty".into(),
            ));
        }
        let mut clients = self.clients.write().await;
        if clients.contains_key(&key) {
            return Err(QwenPawError::Config(format!(
                "MCP client '{key}' already exists"
            )));
        }
        let info = McpClientInfo {
            key: key.clone(),
            name: req.name,
            description: req.description,
            enabled: req.enabled,
            transport: req.transport,
            url: req.url,
            headers: req.headers,
            command: req.command,
            args: req.args,
            env: req.env,
            cwd: req.cwd,
            http_timeout: req.http_timeout,
            tools: req.tools,
            oauth_status: None,
            access_summary: McpAccessSummary::default(),
        };
        clients.insert(key, info.clone());
        drop(clients);
        self.persist().await?;
        Ok(info)
    }

    pub async fn update_client(
        &self,
        key: &str,
        req: McpClientUpdateRequest,
    ) -> Result<McpClientInfo> {
        let mut clients = self.clients.write().await;
        let info = clients
            .get_mut(key)
            .ok_or_else(|| QwenPawError::Config(format!("MCP client not found: {key}")))?;
        if let Some(v) = req.name {
            info.name = v;
        }
        if let Some(v) = req.description {
            info.description = v;
        }
        if let Some(v) = req.enabled {
            info.enabled = v;
        }
        if let Some(v) = req.transport {
            info.transport = v;
        }
        if let Some(v) = req.url {
            info.url = v;
        }
        if let Some(v) = req.headers {
            info.headers = v;
        }
        if let Some(v) = req.command {
            info.command = v;
        }
        if let Some(v) = req.args {
            info.args = v;
        }
        if let Some(v) = req.env {
            info.env = v;
        }
        if let Some(v) = req.cwd {
            info.cwd = v;
        }
        if let Some(v) = req.http_timeout {
            info.http_timeout = Some(v);
        }
        if let Some(v) = req.tools {
            info.tools = v;
        }
        let cloned = info.clone();
        drop(clients);
        self.persist().await?;
        Ok(cloned)
    }

    pub async fn delete_client(&self, key: &str) -> Result<bool> {
        if let Some(client) = self.live.write().await.remove(key) {
            let _ = client.close().await;
        }
        let removed = self.clients.write().await.remove(key).is_some();
        self.policies.write().await.remove(key);
        if removed {
            self.persist().await?;
        }
        Ok(removed)
    }

    pub async fn toggle_client(&self, key: &str) -> Result<McpClientInfo> {
        let mut clients = self.clients.write().await;
        let info = clients
            .get_mut(key)
            .ok_or_else(|| QwenPawError::Config(format!("MCP client not found: {key}")))?;
        info.enabled = !info.enabled;
        let cloned = info.clone();
        drop(clients);
        if !cloned.enabled {
            if let Some(client) = self.live.write().await.remove(key) {
                let _ = client.close().await;
            }
        }
        self.persist().await?;
        Ok(cloned)
    }

    pub async fn update_tool_whitelist(
        &self,
        key: &str,
        tools: Option<Vec<String>>,
    ) -> Result<McpClientInfo> {
        self.update_client(
            key,
            McpClientUpdateRequest {
                tools: Some(tools),
                ..Default::default()
            },
        )
        .await
    }

    pub async fn get_policy(&self, key: &str) -> McpAccessPolicy {
        self.policies
            .read()
            .await
            .get(key)
            .cloned()
            .unwrap_or_default()
    }

    pub async fn update_policy(
        &self,
        key: &str,
        policy: McpAccessPolicy,
    ) -> Result<McpAccessPolicy> {
        let summary = policy.summary();
        self.policies
            .write()
            .await
            .insert(key.to_string(), policy.clone());
        if let Some(info) = self.clients.write().await.get_mut(key) {
            info.access_summary = summary;
        }
        self.persist().await?;
        Ok(policy)
    }

    pub async fn evaluate_policy(
        &self,
        key: &str,
        tool_name: &str,
        source_value: &str,
        subject_value: Option<&str>,
    ) -> McpAccessEffect {
        let policy = self.get_policy(key).await;
        policy.evaluate(tool_name, source_value, subject_value)
    }

    /// Begin a pending OAuth flow for `client_key` and return its CSRF state token.
    pub async fn start_oauth_pending(&self, client_key: &str, scope: &str) -> String {
        let state_token = uuid::Uuid::new_v4().simple().to_string();
        self.pending_oauth.write().await.insert(
            state_token.clone(),
            PendingOAuthFlow {
                state_token: state_token.clone(),
                client_key: client_key.to_string(),
                scope: scope.to_string(),
                created_at: Utc::now(),
            },
        );
        state_token
    }

    /// Complete a pending OAuth flow and mark the client authorized.
    pub async fn complete_oauth(
        &self,
        state_token: &str,
        client_id: &str,
        expires_at: f64,
    ) -> Result<McpClientOAuthStatus> {
        let flow = self
            .pending_oauth
            .write()
            .await
            .remove(state_token)
            .ok_or_else(|| QwenPawError::Auth("unknown or expired OAuth state token".into()))?;
        let status = McpClientOAuthStatus {
            authorized: true,
            expires_at,
            scope: flow.scope,
            client_id: client_id.to_string(),
            can_revoke: true,
        };
        if let Some(info) = self.clients.write().await.get_mut(&flow.client_key) {
            info.oauth_status = Some(status.clone());
        }
        self.persist().await?;
        Ok(status)
    }

    pub async fn revoke_oauth(&self, key: &str) -> Result<()> {
        if let Some(info) = self.clients.write().await.get_mut(key) {
            info.oauth_status = Some(McpClientOAuthStatus::default());
        }
        self.persist().await
    }

    /// Inject a pre-built or mock [`McpClient`] for `key`.
    pub async fn attach_live_client(&self, key: impl Into<String>, client: Arc<dyn McpClient>) {
        self.live.write().await.insert(key.into(), client);
    }

    /// Connect and initialize an MCP client according to its stored transport config.
    pub async fn connect_client(&self, key: &str) -> Result<Arc<dyn McpClient>> {
        if let Some(existing) = self.live.read().await.get(key).cloned() {
            return Ok(existing);
        }
        let info = self
            .get_client(key)
            .await
            .ok_or_else(|| QwenPawError::Config(format!("MCP client not found: {key}")))?;
        if !info.enabled {
            return Err(QwenPawError::Config(format!(
                "MCP client '{key}' is disabled"
            )));
        }

        let client: Arc<dyn McpClient> = match info.transport {
            McpTransport::StreamableHttp => Arc::new(StreamableHttpMcpClient::new(
                info.url.clone(),
                info.headers.clone(),
                info.http_timeout,
            )?),
            McpTransport::Sse => Arc::new(SseMcpClient::new(
                info.url.clone(),
                info.headers.clone(),
                info.http_timeout,
            )?),
            McpTransport::Stdio => {
                if info.command.trim().is_empty() {
                    return Err(QwenPawError::Config(format!(
                        "stdio MCP client '{key}' requires a non-empty command"
                    )));
                }
                let mut spec = SpawnSpec::new(info.command.clone(), info.args.clone())
                    .with_timeout_ms(
                        (info.http_timeout.unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS) * 1000.0) as u64,
                    );
                for (k, v) in &info.env {
                    spec = spec.with_env(k.clone(), v.clone());
                }
                if !info.cwd.trim().is_empty() {
                    spec = spec.with_cwd(PathBuf::from(&info.cwd));
                }
                Arc::new(StdioMcpClient::new(spec, Arc::clone(&self.spawner)))
            }
        };
        let _ = client.initialize().await?;
        self.live
            .write()
            .await
            .insert(key.to_string(), Arc::clone(&client));
        Ok(client)
    }

    /// List tools from a connected MCP server, marking enabled state per whitelist.
    pub async fn list_tools(&self, key: &str) -> Result<Vec<McpToolInfo>> {
        let info = self
            .get_client(key)
            .await
            .ok_or_else(|| QwenPawError::Config(format!("MCP client not found: {key}")))?;
        let client = self.connect_client(key).await?;
        let mut tools = client.list_tools().await?;
        if let Some(ref whitelist) = info.tools {
            for t in &mut tools {
                t.enabled = whitelist.contains(&t.name);
            }
        }
        Ok(tools)
    }

    /// Call a tool on an MCP server after enforcing whitelist & access policy.
    pub async fn call_tool(
        &self,
        key: &str,
        tool_name: &str,
        arguments: Value,
        source_value: &str,
        subject_value: Option<&str>,
    ) -> Result<Value> {
        let info = self
            .get_client(key)
            .await
            .ok_or_else(|| QwenPawError::Config(format!("MCP client not found: {key}")))?;
        if !info.enabled {
            return Err(QwenPawError::Config(format!(
                "MCP client '{key}' is disabled"
            )));
        }
        if let Some(ref whitelist) = info.tools {
            if !whitelist.iter().any(|t| t == tool_name) {
                return Err(QwenPawError::SandboxViolation(format!(
                    "MCP tool '{tool_name}' is not in whitelist for client '{key}'"
                )));
            }
        }
        match self
            .evaluate_policy(key, tool_name, source_value, subject_value)
            .await
        {
            McpAccessEffect::Allow => {}
            McpAccessEffect::Ask => {
                return Err(QwenPawError::SandboxViolation(format!(
                    "MCP tool '{key}/{tool_name}' requires interactive approval"
                )));
            }
            McpAccessEffect::Deny => {
                return Err(QwenPawError::SandboxViolation(format!(
                    "MCP tool '{key}/{tool_name}' denied by access policy"
                )));
            }
        }
        let client = self.connect_client(key).await?;
        client.call_tool(tool_name, arguments).await
    }

    /// Close all active live MCP client connections.
    pub async fn close_all(&self) -> Result<()> {
        let clients: Vec<Arc<dyn McpClient>> =
            self.live.write().await.drain().map(|(_, c)| c).collect();
        for c in clients {
            let _ = c.close().await;
        }
        Ok(())
    }

    async fn persist(&self) -> Result<()> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        let snapshot = PersistedMcpState {
            clients: self.clients.read().await.clone(),
            policies: self.policies.read().await.clone(),
        };
        write_json_atomic(path, &snapshot, Some(0o600))
    }
}

fn unwrap_jsonrpc_result(envelope: Value) -> Result<Value> {
    if let Some(err) = envelope.get("error") {
        return Err(QwenPawError::ExternalService(format!(
            "MCP JSON-RPC error: {err}"
        )));
    }
    Ok(envelope.get("result").cloned().unwrap_or_else(|| json!({})))
}

fn parse_tools_list(result: &Value) -> Result<Vec<McpToolInfo>> {
    let items = result
        .get("tools")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let schema_val = item
            .get("inputSchema")
            .or_else(|| item.get("input_schema"))
            .and_then(Value::as_object);
        let input_schema = schema_val
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        out.push(McpToolInfo {
            name: name.to_string(),
            description,
            enabled: true,
            input_schema,
        });
    }
    Ok(out)
}

fn extract_sse_jsonrpc(body: &str, expected_id: Option<u64>) -> Result<Value> {
    let mut last_json = None;
    for line in body.lines() {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            if expected_id.is_some() && val.get("id").and_then(Value::as_u64) == expected_id {
                return Ok(val);
            }
            last_json = Some(val);
        }
    }
    last_json.ok_or_else(|| {
        QwenPawError::ExternalService("no JSON-RPC payload found in SSE response".into())
    })
}

fn extract_sse_endpoint(base_url: &str, body: &str) -> Option<String> {
    let mut is_endpoint_event = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(ev) = trimmed.strip_prefix("event:") {
            is_endpoint_event = ev.trim() == "endpoint";
        } else if is_endpoint_event {
            if let Some(data) = trimmed.strip_prefix("data:") {
                let raw = data.trim();
                if raw.starts_with("http://") || raw.starts_with("https://") {
                    return Some(raw.to_string());
                }
                if raw.starts_with('/') {
                    if let Ok(parsed) = reqwest::Url::parse(base_url) {
                        if let Ok(joined) = parsed.join(raw) {
                            return Some(joined.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn take_matching_jsonrpc(buf: &mut String, id: u64) -> Option<Value> {
    let mut remaining = String::new();
    let mut found: Option<Value> = None;

    let ends_with_nl = buf.ends_with('\n');
    let lines: Vec<&str> = buf.split('\n').collect();
    let complete_count = if ends_with_nl {
        lines.len()
    } else {
        lines.len().saturating_sub(1)
    };

    for (idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if idx < complete_count {
            let trimmed = line.trim();
            if found.is_none() && trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    if val.get("id").and_then(Value::as_u64) == Some(id)
                        && (val.get("result").is_some() || val.get("error").is_some())
                    {
                        found = Some(val);
                        continue;
                    }
                }
            }
        } else if !raw_line.is_empty() {
            remaining.push_str(raw_line);
        }
    }

    *buf = remaining;
    found
}
