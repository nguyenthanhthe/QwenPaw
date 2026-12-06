//! Agent Client Protocol (ACP) bidirectional JSON-RPC 2.0 server, host-side
//! `AcpService`, `AcpHostedClient`, `AcpPermissionAdapter`, and `SessionMcpAdapter`.
//!
//! Mirrors `src/qwenpaw/agents/acp/{core,client,permissions,server,service,session_mcp,node_runtime,meta}.py`.
//! Strictly uses [`qwenpaw_sandbox::ProcessSpawner`] for child processes and
//! [`qwenpaw_security`] primitives for destructive command and boundary checks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_core::Stream;
use futures_util::StreamExt;
use qwenpaw_config::{ACPAgentConfig, ACPConfig, ModelSlotConfig};
use qwenpaw_sandbox::{InteractiveProcess, PortablePtySpawner, ProcessSpawner, SpawnSpec};
use qwenpaw_security::{
    approval_display_fields, is_command_destructive, is_path_outside_boundary, ApprovalActor,
    ApprovalDecision, ApprovalScope, ApprovalService, PendingApproval,
};
use qwenpaw_skills_mcp::{
    McpAccessEffect, McpAccessPolicy, McpClientCreateRequest, McpManager, McpTransport,
};
use qwenpaw_types::{
    normalize_resolved_path, AgentRequest, Event, Message, QwenPawError, Result, RunStatus,
    TokenUsageRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::commands::QWENPAW_VERSION;
use crate::types::{AgentEvent, AvailableCommandInfo};

// ---------------------------------------------------------------------------
// Constants & Metadata Keys
// ---------------------------------------------------------------------------

pub const ACP_PROTOCOL_VERSION: u32 = 1;
pub const ACP_PROJECT_DIR_META_KEY: &str = "qwenpaw.project_dir";
pub const ACP_EPHEMERAL_META_KEY: &str = "qwenpaw.ephemeral";
pub const ACP_APPROVAL_EXPIRES_AT_META_KEY: &str = "qwenpaw.approval_expires_at";
pub const ACP_ERROR_META_KEY: &str = "qwenpaw.error";
pub const ACP_AGENT_META_KEY: &str = "qwenpaw.agent";
pub const ACP_KEEPALIVE_META_KEY: &str = "qwenpaw.keepalive";
pub const ACP_MCP_SCOPE_PREFIX: &str = "acp-session:";
pub const DRIVER_SCOPE_CONTEXT_KEY: &str = "driver_scope_id";
pub const NPM_CACHE_ENV: &str = "NPM_CONFIG_CACHE";

pub const MODE_CONFIG_ID: &str = "mode";
pub const MODE_DEFAULT: &str = "default";
pub const MODE_BYPASS: &str = "bypassPermissions";

const MAX_DISPLAY_PATHS: usize = 5;
const ACP_KEEPALIVE_SECONDS: u64 = 20;

const PATH_ARG_KEYS: &[&str] = &[
    "path",
    "file_path",
    "filePath",
    "abs_path",
    "absolute_path",
    "target_file",
    "notebook_path",
    "old_path",
    "new_path",
];

const ALLOW_OPTION_KIND_PREFERENCE: &[&str] = &["allow_once", "allow_always"];
const ALLOW_OPTION_ID_PREFERENCE: &[&str] =
    &["allow_once", "allow_always", "allow", "yes", "approve"];

// ---------------------------------------------------------------------------
// Core Protocol Wire Models
// ---------------------------------------------------------------------------

/// Named key-value pair used by ACP MCP server records (`env`, `headers`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpMcpNamedValue {
    pub name: String,
    pub value: String,
}

/// ACP MCP server specification supplied in `session/new`, `session/load`, or `session/resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AcpMcpServerSpec {
    HttpOrSse {
        #[serde(rename = "type")]
        transport: String,
        name: String,
        url: String,
        #[serde(default)]
        headers: Vec<AcpMcpNamedValue>,
    },
    Stdio {
        name: String,
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: Vec<AcpMcpNamedValue>,
    },
}

/// Prompt / message content block in ACP JSON-RPC messages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AcpContentBlock {
    Text {
        text: String,
    },
    Image {
        #[serde(default)]
        data: Option<String>,
        #[serde(default, rename = "mimeType")]
        mime_type: Option<String>,
        #[serde(default)]
        uri: Option<String>,
    },
    Audio {
        #[serde(default)]
        data: Option<String>,
        #[serde(default, rename = "mimeType")]
        mime_type: Option<String>,
    },
    Resource {
        #[serde(default)]
        uri: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default, rename = "mimeType")]
        mime_type: Option<String>,
        #[serde(default)]
        text: Option<String>,
    },
    #[serde(other)]
    Unknown,
}

impl AcpContentBlock {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }
}

/// Extract concatenated plain text from ACP prompt blocks.
pub fn extract_prompt_text(blocks: &[AcpContentBlock]) -> String {
    let mut parts = Vec::new();
    for b in blocks {
        match b {
            AcpContentBlock::Text { text } if !text.is_empty() => parts.push(text.as_str()),
            AcpContentBlock::Resource { text: Some(t), .. } if !t.is_empty() => {
                parts.push(t.as_str())
            }
            _ => {}
        }
    }
    parts.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpImplementation {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpMcpCapabilities {
    #[serde(default)]
    pub http: bool,
    #[serde(default)]
    pub sse: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpSessionCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpAgentCapabilities {
    #[serde(default)]
    pub load_session: bool,
    #[serde(default)]
    pub mcp_capabilities: AcpMcpCapabilities,
    #[serde(default)]
    pub session_capabilities: AcpSessionCapabilities,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeParams {
    pub protocol_version: u32,
    #[serde(default)]
    pub client_capabilities: Option<Value>,
    #[serde(default)]
    pub client_info: Option<AcpImplementation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitializeResult {
    pub protocol_version: u32,
    pub agent_capabilities: AcpAgentCapabilities,
    pub agent_info: AcpImplementation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpModelInfo {
    pub model_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionModelState {
    pub available_models: Vec<AcpModelInfo>,
    pub current_model_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfigSelectOption {
    pub value: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionConfigOptionSelect {
    #[serde(rename = "type")]
    pub r#type: String,
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub current_value: String,
    pub options: Vec<SessionConfigSelectOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpSessionInfoEntry {
    pub session_id: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionOption {
    #[serde(alias = "option_id")]
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RequestPermissionOutcome {
    #[serde(rename_all = "camelCase")]
    Selected {
        #[serde(alias = "option_id")]
        option_id: String,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionResponse {
    pub outcome: RequestPermissionOutcome,
}

/// Suspended external permission request awaiting user/caller resolution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuspendedPermission {
    pub payload: Value,
    pub options: Vec<Value>,
    pub agent: String,
    pub tool_name: String,
    pub tool_kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_true")]
    pub requires_user_confirmation: bool,
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// AcpTurnExecutor & AcpPermissionPrompter Traits (Server Decoupling)
// ---------------------------------------------------------------------------

/// Session configuration passed from [`AcpServer`] to [`AcpTurnExecutor`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcpSessionConfig {
    pub session_id: String,
    pub cwd: PathBuf,
    pub user_id: String,
    pub mode: String,
    pub mcp_servers: Vec<AcpMcpServerSpec>,
    pub project_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub driver_scope_id: String,
    pub extras: BTreeMap<String, Value>,
}

/// Session initialization metadata returned by [`AcpTurnExecutor`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AcpNewSessionResult {
    pub session_id: String,
    pub available_models: Vec<AcpModelInfo>,
    pub current_model_id: Option<String>,
    pub meta: BTreeMap<String, Value>,
}

/// Async stream of [`AgentEvent`] values produced during a single ACP prompt turn.
pub type AcpEventStream = Pin<Box<dyn Stream<Item = Result<AgentEvent>> + Send>>;

/// Server-to-client permission prompt bridge passed into [`AcpPromptRequest`].
#[async_trait]
pub trait AcpPermissionPrompter: Send + Sync {
    async fn request_permission(
        &self,
        session_id: &str,
        tool_call: Value,
        options: Vec<PermissionOption>,
    ) -> Result<RequestPermissionOutcome>;
}

/// Prompt execution parameters passed from [`AcpServer`] to [`AcpTurnExecutor::prompt_stream`].
#[derive(Clone)]
pub struct AcpPromptRequest {
    pub session_id: String,
    pub message_id: Option<String>,
    pub text: String,
    pub blocks: Vec<AcpContentBlock>,
    pub bypass_tool_guard: bool,
    pub model_slot_override: Option<ModelSlotConfig>,
    pub project_dir: Option<PathBuf>,
    pub driver_scope_id: Option<String>,
    pub permission_prompter: Option<Arc<dyn AcpPermissionPrompter>>,
    pub cancel_token: CancellationToken,
    pub extras: BTreeMap<String, Value>,
}

impl AcpPromptRequest {
    pub fn to_agent_request(&self, user_id: impl Into<String>) -> AgentRequest {
        let mut req = AgentRequest {
            input: vec![Message::user(&self.text)],
            session_id: Some(self.session_id.clone()),
            user_id: Some(user_id.into()),
            ..AgentRequest::default()
        };
        if self.bypass_tool_guard {
            req.extra
                .insert("_headless_tool_guard".to_string(), json!("false"));
        }
        if let Some(ref pdir) = self.project_dir {
            req.extra.insert(
                "project_dir".to_string(),
                json!(pdir.to_string_lossy().as_ref()),
            );
        }
        if let Some(ref scope) = self.driver_scope_id {
            req.extra
                .insert(DRIVER_SCOPE_CONTEXT_KEY.to_string(), json!(scope));
        }
        req
    }
}

/// Decoupled execution backend trait implemented by `Workspace` (in Wave A2b)
/// or mock executors in unit tests.
#[async_trait]
pub trait AcpTurnExecutor: Send + Sync {
    async fn new_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult>;
    async fn load_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult>;
    async fn prompt_stream(&self, req: AcpPromptRequest) -> Result<AcpEventStream>;
    async fn cancel(&self, session_id: &str) -> Result<()>;
    async fn set_model(&self, session_id: &str, model_id: &str) -> Result<()>;
    async fn available_commands(&self, session_id: &str) -> Result<Vec<AvailableCommandInfo>>;

    async fn close_session(&self, _session_id: &str) -> Result<()> {
        Ok(())
    }

    async fn set_config_option(
        &self,
        _session_id: &str,
        _config_id: &str,
        _value: &Value,
    ) -> Result<()> {
        Ok(())
    }

    fn approval_service(&self) -> Option<Arc<ApprovalService>> {
        None
    }
}

// ---------------------------------------------------------------------------
// SessionMcpAdapter (Transient ACP Session MCP Drivers)
// ---------------------------------------------------------------------------

/// Transient MCP driver card derived from an ACP client's `mcpServers` list.
#[derive(Debug, Clone, PartialEq)]
pub struct AcpTransientMcpCard {
    pub driver_name: String,
    pub scope_id: String,
    pub server_name: String,
    pub request: McpClientCreateRequest,
    pub default_policy: McpAccessPolicy,
}

/// Adapter converting ACP `mcpServers` entries into scoped, `Ask`-defaulted
/// transient [`McpClientCreateRequest`] registrations.
pub struct SessionMcpAdapter;

impl SessionMcpAdapter {
    pub fn scope_id(session_id: &str) -> Result<String> {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return Err(QwenPawError::Acp(
                "ACP session id must be non-empty".to_string(),
            ));
        }
        Ok(format!("{ACP_MCP_SCOPE_PREFIX}{trimmed}"))
    }

    pub fn transient_driver_name(session_id: &str, server_name: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(session_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(server_name.as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("acp_{}", &digest[..20])
    }

    pub fn build_cards(
        session_id: &str,
        servers: &[AcpMcpServerSpec],
        session_cwd: &str,
    ) -> Result<Vec<AcpTransientMcpCard>> {
        let scope_id = Self::scope_id(session_id)?;
        let mut cards = Vec::with_capacity(servers.len());
        let mut seen_names = HashSet::new();

        for server in servers {
            let (name, req) = match server {
                AcpMcpServerSpec::Stdio {
                    name,
                    command,
                    args,
                    env,
                } => {
                    let name = require_non_empty(name, "name")?;
                    let command = require_non_empty(command, "command")?;
                    let cwd = require_non_empty(session_cwd, "session cwd")?;
                    let env_map = collect_named_values(env, "environment")?;
                    (
                        name.clone(),
                        McpClientCreateRequest {
                            name: name.clone(),
                            description: "MCP server supplied by the ACP client.".to_string(),
                            enabled: true,
                            transport: McpTransport::Stdio,
                            url: String::new(),
                            headers: BTreeMap::new(),
                            command,
                            args: args.clone(),
                            env: env_map,
                            cwd,
                            http_timeout: None,
                            tools: None,
                        },
                    )
                }
                AcpMcpServerSpec::HttpOrSse {
                    transport,
                    name,
                    url,
                    headers,
                } => {
                    let name = require_non_empty(name, "name")?;
                    let url = require_non_empty(url, "url")?;
                    let headers_map = collect_named_values(headers, "HTTP header")?;
                    let m_transport = match transport.trim().to_ascii_lowercase().as_str() {
                        "http" | "streamable_http" | "streamablehttp" => {
                            McpTransport::StreamableHttp
                        }
                        "sse" => McpTransport::Sse,
                        other => {
                            return Err(QwenPawError::Acp(format!(
                                "Unsupported ACP MCP server transport: {other}"
                            )));
                        }
                    };
                    (
                        name.clone(),
                        McpClientCreateRequest {
                            name: name.clone(),
                            description: "MCP server supplied by the ACP client.".to_string(),
                            enabled: true,
                            transport: m_transport,
                            url,
                            headers: headers_map,
                            command: String::new(),
                            args: Vec::new(),
                            env: BTreeMap::new(),
                            cwd: String::new(),
                            http_timeout: None,
                            tools: None,
                        },
                    )
                }
            };

            if !seen_names.insert(name.clone()) {
                return Err(QwenPawError::Acp(format!(
                    "Duplicate ACP MCP server name in session: {name}"
                )));
            }

            let driver_name = Self::transient_driver_name(session_id, &name);
            let default_policy = McpAccessPolicy {
                default_effect: McpAccessEffect::Ask,
                ..McpAccessPolicy::default()
            };
            cards.push(AcpTransientMcpCard {
                driver_name,
                scope_id: scope_id.clone(),
                server_name: name,
                request: req,
                default_policy,
            });
        }

        Ok(cards)
    }

    /// Replace transient MCP clients registered for `session_id` inside `manager`.
    pub async fn sync_into_mcp_manager(
        manager: &McpManager,
        session_id: &str,
        servers: &[AcpMcpServerSpec],
        session_cwd: &str,
    ) -> Result<Vec<String>> {
        let cards = Self::build_cards(session_id, servers, session_cwd)?;
        let _ = Self::remove_from_mcp_manager(manager, session_id).await?;
        let mut keys = Vec::with_capacity(cards.len());
        let mut prefix_tag = Self::scope_id(session_id)?;
        prefix_tag.push('\n');
        for mut card in cards {
            card.request.description = format!("{}{}", prefix_tag, card.request.description);
            let key = card.driver_name.clone();
            manager.create_client(&key, card.request).await?;
            manager.update_policy(&key, card.default_policy).await?;
            keys.push(key);
        }
        Ok(keys)
    }

    /// Remove all transient MCP clients registered for `session_id` from `manager`.
    pub async fn remove_from_mcp_manager(manager: &McpManager, session_id: &str) -> Result<usize> {
        let scope_id = Self::scope_id(session_id)?;
        let prefix = format!("{scope_id}\n");
        let clients = manager.list_clients().await;
        let mut removed = 0usize;
        for client in clients {
            if client.description.starts_with(&prefix) && manager.delete_client(&client.key).await?
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn require_non_empty(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QwenPawError::Acp(format!(
            "ACP MCP server {field} must be non-empty"
        )));
    }
    Ok(trimmed.to_string())
}

fn collect_named_values(
    items: &[AcpMcpNamedValue],
    label: &str,
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut seen_folded = HashSet::new();
    for item in items {
        let name = require_non_empty(&item.name, label)?;
        let folded = name.to_ascii_lowercase();
        if !seen_folded.insert(folded) {
            return Err(QwenPawError::Acp(format!(
                "Duplicate ACP MCP {label}: {name}"
            )));
        }
        out.insert(name, item.value.clone());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// AcpPermissionAdapter (Hard-Blocks & Option Resolution)
// ---------------------------------------------------------------------------

/// Evaluates ACP `session/request_permission` tool calls against destructive-command
/// and workspace path-boundary rules using [`qwenpaw_security`].
#[derive(Debug, Clone)]
pub struct AcpPermissionAdapter {
    pub cwd: String,
    pub trusted: bool,
}

impl AcpPermissionAdapter {
    pub fn new(cwd: impl AsRef<Path>, trusted: bool) -> Self {
        let raw = cwd.as_ref();
        let resolved = normalize_resolved_path(
            std::fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf()),
        );
        Self {
            cwd: resolved.to_string_lossy().into_owned(),
            trusted,
        }
    }

    pub fn build_suspended_permission(
        &self,
        agent: &str,
        tool_call: &Value,
        options: &[Value],
        prior_state: Option<&Value>,
    ) -> SuspendedPermission {
        let merged = self.merged_payload(tool_call, prior_state);
        let command = self.command_with_prior(tool_call, prior_state);
        let paths = self.extract_paths(&merged);
        let mut target = self.compute_target(&merged, &paths, command.as_deref());
        if paths.is_empty() {
            if let Some(ref cmd) = command {
                target = Some(cmd.clone());
            }
        }
        let option_payloads: Vec<Value> =
            options.iter().filter(|v| v.is_object()).cloned().collect();

        SuspendedPermission {
            payload: json!({
                "toolCall": merged,
                "options": option_payloads,
            }),
            options: option_payloads,
            agent: agent.to_string(),
            tool_name: Self::tool_name(&merged),
            tool_kind: Self::tool_kind(&merged),
            target,
            action: Self::action(&merged),
            summary: Self::summary(&merged),
            command,
            paths: paths.into_iter().take(MAX_DISPLAY_PATHS).collect(),
            requires_user_confirmation: true,
        }
    }

    pub fn resolve_option_by_id<'a>(
        &self,
        options: &'a [Value],
        option_id: &str,
    ) -> Option<&'a Value> {
        let key = option_id.trim();
        if key.is_empty() {
            return None;
        }
        options.iter().find(|opt| {
            opt.get("optionId")
                .or_else(|| opt.get("option_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                == Some(key)
        })
    }

    pub fn selected_response(&self, option: Option<&Value>) -> RequestPermissionResponse {
        let Some(opt) = option else {
            return self.cancelled_response();
        };
        let option_id = opt
            .get("optionId")
            .or_else(|| opt.get("option_id"))
            .and_then(Value::as_str)
            .unwrap_or("selected")
            .to_string();
        RequestPermissionResponse {
            outcome: RequestPermissionOutcome::Selected { option_id },
        }
    }

    pub fn cancelled_response(&self) -> RequestPermissionResponse {
        RequestPermissionResponse {
            outcome: RequestPermissionOutcome::Cancelled,
        }
    }

    pub fn is_hard_blocked(&self, tool_call: &Value, prior_state: Option<&Value>) -> bool {
        let merged = self.merged_payload(tool_call, prior_state);
        let command = self
            .command_with_prior(tool_call, prior_state)
            .unwrap_or_default();
        let cwd_path = Path::new(&self.cwd);

        if !command.is_empty() && is_command_destructive(&command, Some(cwd_path)) {
            return true;
        }

        for path_val in self.extract_paths(&merged) {
            if is_path_outside_boundary(&path_val, cwd_path, true, false) {
                return true;
            }
        }
        false
    }

    pub fn pick_allow_option<'a>(&self, options: &'a [Value]) -> Option<&'a Value> {
        for preferred_kind in ALLOW_OPTION_KIND_PREFERENCE {
            if let Some(opt) = options.iter().find(|o| {
                o.get("kind")
                    .and_then(Value::as_str)
                    .is_some_and(|k| k.eq_ignore_ascii_case(preferred_kind))
            }) {
                return Some(opt);
            }
        }
        for preferred_id in ALLOW_OPTION_ID_PREFERENCE {
            if let Some(opt) = options.iter().find(|o| {
                o.get("optionId")
                    .or_else(|| o.get("option_id"))
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.eq_ignore_ascii_case(preferred_id))
            }) {
                return Some(opt);
            }
        }
        options.iter().find(|o| {
            o.get("optionId")
                .or_else(|| o.get("option_id"))
                .and_then(Value::as_str)
                .is_some_and(|id| id.to_ascii_lowercase().contains("allow"))
        })
    }

    fn merged_payload(&self, tool_call: &Value, prior_state: Option<&Value>) -> Value {
        let Some(payload) = tool_call.as_object() else {
            return prior_state.cloned().unwrap_or_else(|| json!({}));
        };
        let Some(prior) = prior_state.and_then(Value::as_object) else {
            return Value::Object(payload.clone());
        };
        let mut merged = prior.clone();
        for (k, v) in payload {
            if is_blank_value(v) {
                continue;
            }
            if matches!(k.as_str(), "content" | "locations") {
                if let Some(existing_arr) = merged.get(k).and_then(Value::as_array) {
                    let mut combined = match v {
                        Value::Array(arr) => arr.clone(),
                        other => vec![other.clone()],
                    };
                    combined.extend(existing_arr.iter().cloned());
                    merged.insert(k.clone(), Value::Array(combined));
                    continue;
                }
            }
            merged.insert(k.clone(), v.clone());
        }
        Value::Object(merged)
    }

    fn argument_dicts(&self, tool_call: &Value) -> Vec<serde_json::Map<String, Value>> {
        let mut out = Vec::new();
        let Some(contents) = tool_call.get("content").and_then(Value::as_array) else {
            return out;
        };
        for item in contents {
            if item.get("type").and_then(Value::as_str) != Some("content") {
                continue;
            }
            let Some(text) = item
                .get("content")
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let trimmed = text.trim();
            if trimmed.starts_with('{') {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                    out.push(map);
                }
            }
        }
        out
    }

    fn argument_command(&self, tool_call: &Value) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(raw_in) = tool_call
            .get("rawInput")
            .or_else(|| tool_call.get("raw_input"))
            .and_then(Value::as_object)
        {
            candidates.push(raw_in.clone());
        }
        candidates.extend(self.argument_dicts(tool_call));
        for args in candidates {
            if let Some(cmd) = args
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(cmd.to_string());
            }
            if let Some(argv) = args
                .get("args")
                .or_else(|| args.get("argv"))
                .and_then(Value::as_array)
            {
                let parts: Vec<String> = argv
                    .iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(str::to_string)
                    .collect();
                if !parts.is_empty() {
                    return Some(parts.join(" "));
                }
            }
        }
        None
    }

    fn title_command(&self, tool_call: &Value) -> Option<String> {
        let kind = tool_call.get("kind").and_then(Value::as_str)?.trim();
        let title = tool_call.get("title").and_then(Value::as_str)?.trim();
        if kind.eq_ignore_ascii_case("execute") && !title.is_empty() {
            Some(title.to_string())
        } else {
            None
        }
    }

    fn command_with_prior(&self, tool_call: &Value, prior_state: Option<&Value>) -> Option<String> {
        if let Some(cmd) = self.argument_command(tool_call) {
            return Some(cmd);
        }
        if let Some(prior) = prior_state {
            if let Some(cmd) = self.argument_command(prior) {
                return Some(cmd);
            }
        }
        self.title_command(tool_call)
            .or_else(|| prior_state.and_then(|p| self.title_command(p)))
    }

    /// Return every filesystem path mentioned in the tool call (uncapped for security!).
    fn extract_paths(&self, tool_call: &Value) -> Vec<String> {
        let mut paths = Vec::new();
        let mut seen = HashSet::new();

        let mut add_path = |val: Option<&Value>| {
            let Some(s) = val.and_then(Value::as_str).map(str::trim) else {
                return;
            };
            if !s.is_empty() && seen.insert(s.to_string()) {
                paths.push(s.to_string());
            }
        };

        if let Some(locs) = tool_call.get("locations").and_then(Value::as_array) {
            for loc in locs {
                add_path(loc.get("path"));
            }
        }
        if let Some(contents) = tool_call.get("content").and_then(Value::as_array) {
            for item in contents {
                if item.get("type").and_then(Value::as_str) == Some("diff") {
                    add_path(item.get("path"));
                }
            }
        }

        let mut arg_sources = Vec::new();
        if let Some(raw_in) = tool_call
            .get("rawInput")
            .or_else(|| tool_call.get("raw_input"))
            .and_then(Value::as_object)
        {
            arg_sources.push(raw_in.clone());
        }
        arg_sources.extend(self.argument_dicts(tool_call));

        for args in arg_sources {
            for key in PATH_ARG_KEYS {
                if let Some(val) = args.get(*key) {
                    if let Some(arr) = val.as_array() {
                        for item in arr {
                            add_path(Some(item));
                        }
                    } else {
                        add_path(Some(val));
                    }
                }
            }
        }

        paths
    }

    fn compute_target(
        &self,
        tool_call: &Value,
        paths: &[String],
        command: Option<&str>,
    ) -> Option<String> {
        if paths.len() == 1 {
            return Some(self.display_path(&paths[0]));
        }
        if paths.len() > 1 {
            return Some(format!("{} files", paths.len()));
        }
        if let Some(cmd) = command {
            return Some(cmd.to_string());
        }
        Self::summary(tool_call)
    }

    fn display_path(&self, raw: &str) -> String {
        if raw.contains('\0') {
            return raw.to_string();
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            if let Ok(canon) = std::fs::canonicalize(p).map(normalize_resolved_path) {
                if let Ok(rel) = canon.strip_prefix(&self.cwd) {
                    return rel.to_string_lossy().into_owned();
                }
            }
        }
        raw.to_string()
    }

    fn tool_name(tool_call: &Value) -> String {
        tool_call
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("external-agent")
            .to_string()
    }

    fn tool_kind(tool_call: &Value) -> String {
        tool_call
            .get("kind")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "other".to_string())
    }

    fn action(tool_call: &Value) -> Option<String> {
        tool_call
            .get("kind")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn summary(tool_call: &Value) -> Option<String> {
        tool_call
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
}

fn is_blank_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// AcpServer (Bidirectional JSON-RPC 2.0 ACP Agent Server)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct JsonRpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

struct AcpServerSession {
    cwd: PathBuf,
    user_id: String,
    mode: String,
    project_dir: Option<PathBuf>,
    ephemeral: bool,
    driver_scope_id: String,
    model_slot: Option<ModelSlotConfig>,
}

/// ACP-compliant JSON-RPC 2.0 server backed by an [`AcpTurnExecutor`].
pub struct AcpServer {
    executor: Arc<dyn AcpTurnExecutor>,
    agent_id: String,
    mcp_manager: Option<Arc<McpManager>>,
    sessions: RwLock<HashMap<String, AcpServerSession>>,
    active_prompts: RwLock<HashMap<String, CancellationToken>>,
    outbound_pending:
        Mutex<HashMap<String, oneshot::Sender<std::result::Result<Value, JsonRpcError>>>>,
    next_outbound_id: AtomicU64,
}

impl AcpServer {
    pub fn new(executor: Arc<dyn AcpTurnExecutor>, agent_id: impl Into<String>) -> Self {
        Self {
            executor,
            agent_id: agent_id.into(),
            mcp_manager: None,
            sessions: RwLock::new(HashMap::new()),
            active_prompts: RwLock::new(HashMap::new()),
            outbound_pending: Mutex::new(HashMap::new()),
            next_outbound_id: AtomicU64::new(1),
        }
    }

    pub fn with_mcp_manager(mut self, mcp_manager: Arc<McpManager>) -> Self {
        self.mcp_manager = Some(mcp_manager);
        self
    }

    /// Run the ACP stdio JSON-RPC 2.0 loop over `stdin` / `stdout`.
    pub async fn serve_stdio(self: Arc<Self>) -> Result<()> {
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        self.serve(stdin, stdout).await
    }

    /// Serve newline-delimited JSON-RPC 2.0 messages over arbitrary async streams
    /// (supports `tokio::io::duplex` for end-to-end testing).
    pub async fn serve<R, W>(self: Arc<Self>, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncBufRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (writer_tx, mut writer_rx) = mpsc::channel::<String>(256);
        let writer_task = tokio::spawn(async move {
            while let Some(line) = writer_rx.recv().await {
                if writer.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if !line.ends_with('\n') && writer.write_all(b"\n").await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
        });

        let mut line = String::new();
        let mut prompt_handles: Vec<JoinHandle<()>> = Vec::new();

        loop {
            line.clear();
            let read = reader.read_line(&mut line).await?;
            if read == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    });
                    let _ = writer_tx.send(err.to_string()).await;
                    continue;
                }
            };

            // 1. Check if this is a JSON-RPC response to a server-initiated request
            //    (e.g., `session/request_permission`).
            if msg.get("method").is_none() && msg.get("id").is_some() {
                let id_key = json_id_key(msg.get("id").unwrap());
                if let Some(tx) = self.outbound_pending.lock().await.remove(&id_key) {
                    if let Some(err_val) = msg.get("error") {
                        let code = err_val
                            .get("code")
                            .and_then(Value::as_i64)
                            .unwrap_or(-32603);
                        let message = err_val
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("Client error")
                            .to_string();
                        let _ = tx.send(Err(JsonRpcError {
                            code,
                            message,
                            data: err_val.get("data").cloned(),
                        }));
                    } else {
                        let _ =
                            tx.send(Ok(msg.get("result").cloned().unwrap_or_else(|| json!({}))));
                    }
                }
                continue;
            }

            let method = msg
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let id = msg.get("id").cloned();
            let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

            // `session/prompt` runs concurrently so `session/cancel` and
            // `session/request_permission` responses flow without deadlock!
            if method == "session/prompt" || method == "prompt" {
                let server = Arc::clone(&self);
                let tx = writer_tx.clone();
                let handle = tokio::spawn(async move {
                    let res = server.handle_prompt(params, &tx).await;
                    if let Some(req_id) = id {
                        let frame = jsonrpc_response_frame(req_id, res);
                        let _ = tx.send(frame).await;
                    }
                });
                prompt_handles.retain(|h| !h.is_finished());
                prompt_handles.push(handle);
                continue;
            }

            let res = self.dispatch_method(&method, params, &writer_tx).await;
            if let Some(req_id) = id {
                let frame = jsonrpc_response_frame(req_id, res);
                let _ = writer_tx.send(frame).await;
            }
        }

        self.cancel_all_prompts().await;
        for h in prompt_handles {
            let _ = h.await;
        }
        drop(writer_tx);
        let _ = writer_task.await;
        Ok(())
    }

    async fn dispatch_method(
        self: &Arc<Self>,
        method: &str,
        params: Value,
        writer_tx: &mpsc::Sender<String>,
    ) -> std::result::Result<Value, JsonRpcError> {
        match method {
            "initialize" => self.handle_initialize(params).await,
            "session/new" | "new_session" => self.handle_new_session(params, writer_tx).await,
            "session/load" | "load_session" => self.handle_load_session(params, writer_tx).await,
            "session/list" | "list_sessions" => self.handle_list_sessions(params).await,
            "session/resume" | "resume_session" => self.handle_resume_session(params).await,
            "session/set_model" | "set_session_model" => self.handle_set_model(params).await,
            "session/set_config_option" | "set_config_option" => {
                self.handle_set_config_option(params).await
            }
            "session/cancel" | "cancel" => self.handle_cancel(params).await,
            "session/close" | "close_session" => self.handle_close_session(params).await,
            _ => Err(JsonRpcError {
                code: -32601,
                message: format!("Method not found: {method}"),
                data: None,
            }),
        }
    }

    async fn handle_initialize(&self, params: Value) -> std::result::Result<Value, JsonRpcError> {
        let parsed: InitializeParams = serde_json::from_value(params).unwrap_or(InitializeParams {
            protocol_version: ACP_PROTOCOL_VERSION,
            client_capabilities: None,
            client_info: None,
        });
        let result = InitializeResult {
            protocol_version: parsed.protocol_version,
            agent_capabilities: AcpAgentCapabilities {
                load_session: true,
                mcp_capabilities: AcpMcpCapabilities {
                    http: true,
                    sse: true,
                },
                session_capabilities: AcpSessionCapabilities {
                    close: Some(json!({})),
                    list: Some(json!({})),
                    resume: Some(json!({})),
                },
            },
            agent_info: AcpImplementation {
                name: "qwenpaw".to_string(),
                title: Some("QwenPaw".to_string()),
                version: QWENPAW_VERSION.to_string(),
            },
        };
        serde_json::to_value(result).map_err(internal_rpc_error)
    }

    async fn handle_new_session(
        self: &Arc<Self>,
        params: Value,
        writer_tx: &mpsc::Sender<String>,
    ) -> std::result::Result<Value, JsonRpcError> {
        let cwd_str = params
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string();
        let mcp_servers: Vec<AcpMcpServerSpec> = params
            .get("mcpServers")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let session_id = Uuid::new_v4().simple().to_string();
        let driver_scope_id = SessionMcpAdapter::scope_id(&session_id).map_err(acp_to_rpc_error)?;

        if let Some(ref mgr) = self.mcp_manager {
            SessionMcpAdapter::sync_into_mcp_manager(mgr, &session_id, &mcp_servers, &cwd_str)
                .await
                .map_err(acp_to_rpc_error)?;
        }

        let project_dir = params
            .get(ACP_PROJECT_DIR_META_KEY)
            .or_else(|| {
                params
                    .get("_meta")
                    .and_then(|m| m.get(ACP_PROJECT_DIR_META_KEY))
            })
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(&cwd_str)));
        let ephemeral = params
            .get(ACP_EPHEMERAL_META_KEY)
            .or_else(|| {
                params
                    .get("_meta")
                    .and_then(|m| m.get(ACP_EPHEMERAL_META_KEY))
            })
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let user_id = format!("acp_{}", session_id.chars().take(8).collect::<String>());

        let cfg = AcpSessionConfig {
            session_id: session_id.clone(),
            cwd: PathBuf::from(&cwd_str),
            user_id: user_id.clone(),
            mode: MODE_DEFAULT.to_string(),
            mcp_servers,
            project_dir: project_dir.clone(),
            ephemeral,
            driver_scope_id: driver_scope_id.clone(),
            extras: BTreeMap::new(),
        };

        let init_res = self
            .executor
            .new_session(&cfg)
            .await
            .map_err(acp_to_rpc_error)?;
        let effective_sid = if init_res.session_id.trim().is_empty() {
            session_id
        } else {
            init_res.session_id
        };

        self.sessions.write().await.insert(
            effective_sid.clone(),
            AcpServerSession {
                cwd: PathBuf::from(&cwd_str),
                user_id,
                mode: MODE_DEFAULT.to_string(),
                project_dir,
                ephemeral,
                driver_scope_id,
                model_slot: None,
            },
        );

        let config_options = self.build_config_options(&effective_sid).await;
        let models = SessionModelState {
            available_models: init_res.available_models,
            current_model_id: init_res.current_model_id.unwrap_or_default(),
        };

        self.advertise_commands(&effective_sid, writer_tx).await;

        Ok(json!({
            "sessionId": effective_sid,
            "configOptions": config_options,
            "models": models,
            "_meta": {
                ACP_AGENT_META_KEY: self.agent_id
            }
        }))
    }

    async fn handle_load_session(
        self: &Arc<Self>,
        params: Value,
        writer_tx: &mpsc::Sender<String>,
    ) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid_params_error("sessionId is required"))?
            .to_string();
        let cwd_str = params
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string();
        let mcp_servers: Vec<AcpMcpServerSpec> = params
            .get("mcpServers")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let driver_scope_id = SessionMcpAdapter::scope_id(&session_id).map_err(acp_to_rpc_error)?;

        if let Some(ref mgr) = self.mcp_manager {
            SessionMcpAdapter::sync_into_mcp_manager(mgr, &session_id, &mcp_servers, &cwd_str)
                .await
                .map_err(acp_to_rpc_error)?;
        }

        let user_id = format!("acp_{}", session_id.chars().take(8).collect::<String>());
        let cfg = AcpSessionConfig {
            session_id: session_id.clone(),
            cwd: PathBuf::from(&cwd_str),
            user_id: user_id.clone(),
            mode: MODE_DEFAULT.to_string(),
            mcp_servers,
            project_dir: Some(PathBuf::from(&cwd_str)),
            ephemeral: false,
            driver_scope_id: driver_scope_id.clone(),
            extras: BTreeMap::new(),
        };

        let _ = self
            .executor
            .load_session(&cfg)
            .await
            .map_err(acp_to_rpc_error)?;

        self.sessions.write().await.insert(
            session_id.clone(),
            AcpServerSession {
                cwd: PathBuf::from(&cwd_str),
                user_id,
                mode: MODE_DEFAULT.to_string(),
                project_dir: Some(PathBuf::from(&cwd_str)),
                ephemeral: false,
                driver_scope_id,
                model_slot: None,
            },
        );

        self.advertise_commands(&session_id, writer_tx).await;
        Ok(json!({
            "_meta": {
                ACP_AGENT_META_KEY: self.agent_id
            }
        }))
    }

    async fn handle_list_sessions(
        &self,
        params: Value,
    ) -> std::result::Result<Value, JsonRpcError> {
        let filter_cwd = params.get("cwd").and_then(Value::as_str);
        let guard = self.sessions.read().await;
        let mut sessions = Vec::new();
        for (sid, info) in guard.iter() {
            let cwd_str = info.cwd.to_string_lossy().into_owned();
            if let Some(target) = filter_cwd {
                if cwd_str != target {
                    continue;
                }
            }
            let prefix: String = sid.chars().take(8).collect();
            sessions.push(AcpSessionInfoEntry {
                session_id: sid.clone(),
                cwd: cwd_str,
                title: Some(format!("ACP session {prefix}")),
            });
        }
        Ok(json!({ "sessions": sessions }))
    }

    async fn handle_resume_session(
        &self,
        params: Value,
    ) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid_params_error("sessionId is required"))?
            .to_string();
        let cwd_str = params
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string();
        let mcp_servers: Vec<AcpMcpServerSpec> = params
            .get("mcpServers")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let driver_scope_id = SessionMcpAdapter::scope_id(&session_id).map_err(acp_to_rpc_error)?;
        if let Some(ref mgr) = self.mcp_manager {
            SessionMcpAdapter::sync_into_mcp_manager(mgr, &session_id, &mcp_servers, &cwd_str)
                .await
                .map_err(acp_to_rpc_error)?;
        }

        let mut guard = self.sessions.write().await;
        let entry = guard.entry(session_id.clone()).or_insert_with(|| {
            let prefix: String = session_id.chars().take(8).collect();
            AcpServerSession {
                cwd: PathBuf::from(&cwd_str),
                user_id: format!("acp_{prefix}"),
                mode: MODE_DEFAULT.to_string(),
                project_dir: Some(PathBuf::from(&cwd_str)),
                ephemeral: false,
                driver_scope_id: driver_scope_id.clone(),
                model_slot: None,
            }
        });
        entry.cwd = PathBuf::from(&cwd_str);
        Ok(json!({}))
    }

    async fn handle_set_model(&self, params: Value) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("sessionId is required"))?;
        let model_id = params
            .get("modelId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("modelId is required"))?;

        self.executor
            .set_model(session_id, model_id)
            .await
            .map_err(|e| invalid_params_error(&e.to_string()))?;

        let (provider_id, model) = match model_id.split_once(':') {
            Some((p, m)) => (p.to_string(), m.to_string()),
            None => (String::new(), model_id.to_string()),
        };
        if let Some(sess) = self.sessions.write().await.get_mut(session_id) {
            sess.model_slot = Some(ModelSlotConfig { provider_id, model });
        }
        Ok(json!({}))
    }

    async fn handle_set_config_option(
        &self,
        params: Value,
    ) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("sessionId is required"))?;
        let config_id = params
            .get("configId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("configId is required"))?;
        let value = params.get("value").cloned().unwrap_or(Value::Null);

        if config_id == MODE_CONFIG_ID {
            let mode_str = value
                .as_str()
                .ok_or_else(|| invalid_params_error("mode value must be a string"))?;
            if mode_str != MODE_DEFAULT && mode_str != MODE_BYPASS {
                return Err(invalid_params_error(&format!(
                    "Invalid mode value: {mode_str:?}. Must be '{MODE_DEFAULT}' or '{MODE_BYPASS}'."
                )));
            }
            if let Some(sess) = self.sessions.write().await.get_mut(session_id) {
                sess.mode = mode_str.to_string();
            }
            let _ = self
                .executor
                .set_config_option(session_id, config_id, &value)
                .await;
            let config_options = self.build_config_options(session_id).await;
            return Ok(json!({ "configOptions": config_options }));
        }

        let _ = self
            .executor
            .set_config_option(session_id, config_id, &value)
            .await;
        Ok(Value::Null)
    }

    async fn handle_cancel(&self, params: Value) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("sessionId is required"))?;
        if let Some(token) = self.active_prompts.read().await.get(session_id) {
            token.cancel();
        }
        let _ = self.executor.cancel(session_id).await;
        if let Some(svc) = self.executor.approval_service() {
            svc.cancel_all_pending_by_root_session(session_id);
        }
        Ok(json!({}))
    }

    async fn handle_close_session(
        &self,
        params: Value,
    ) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_params_error("sessionId is required"))?;
        if let Some(token) = self.active_prompts.read().await.get(session_id) {
            token.cancel();
        }
        if let Some(svc) = self.executor.approval_service() {
            svc.cancel_all_pending_by_root_session(session_id);
        }
        if let Some(ref mgr) = self.mcp_manager {
            let _ = SessionMcpAdapter::remove_from_mcp_manager(mgr, session_id).await;
        }
        let _ = self.executor.close_session(session_id).await;
        self.sessions.write().await.remove(session_id);
        Ok(json!({}))
    }

    async fn handle_prompt(
        self: &Arc<Self>,
        params: Value,
        writer_tx: &mpsc::Sender<String>,
    ) -> std::result::Result<Value, JsonRpcError> {
        let session_id = params
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid_params_error("sessionId is required"))?
            .to_string();
        let blocks: Vec<AcpContentBlock> = params
            .get("prompt")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let text = extract_prompt_text(&blocks);
        if text.is_empty() {
            return Ok(json!({ "stopReason": "end_turn" }));
        }

        let cancel_token = CancellationToken::new();
        {
            let mut active = self.active_prompts.write().await;
            if active.contains_key(&session_id) {
                return Err(invalid_params_error(
                    "This session already has an active prompt",
                ));
            }
            active.insert(session_id.clone(), cancel_token.clone());
        }

        struct PromptCleanup<'a> {
            server: &'a AcpServer,
            session_id: String,
        }
        impl Drop for PromptCleanup<'_> {
            fn drop(&mut self) {
                if let Ok(mut active) = self.server.active_prompts.try_write() {
                    active.remove(&self.session_id);
                }
            }
        }
        let _cleanup = PromptCleanup {
            server: self,
            session_id: session_id.clone(),
        };

        let sess = self.sessions.read().await.get(&session_id).map(|s| {
            (
                s.user_id.clone(),
                s.mode.clone(),
                s.model_slot.clone(),
                s.project_dir.clone(),
                s.driver_scope_id.clone(),
                s.ephemeral,
            )
        });
        let (user_id, mode, model_slot, project_dir, driver_scope_id, ephemeral) = sess
            .unwrap_or_else(|| {
                let prefix: String = session_id.chars().take(8).collect();
                (
                    format!("acp_{prefix}"),
                    MODE_DEFAULT.to_string(),
                    None,
                    None,
                    format!("{ACP_MCP_SCOPE_PREFIX}{session_id}"),
                    false,
                )
            });

        let mut extras = BTreeMap::new();
        extras.insert("user_id".to_string(), json!(user_id));
        if ephemeral {
            extras.insert(ACP_EPHEMERAL_META_KEY.to_string(), json!(true));
        }

        let prompter: Arc<dyn AcpPermissionPrompter> = Arc::new(ServerWirePermissionPrompter {
            server: Arc::clone(self),
            writer_tx: writer_tx.clone(),
        });

        let req = AcpPromptRequest {
            session_id: session_id.clone(),
            message_id: params
                .get("messageId")
                .and_then(Value::as_str)
                .map(str::to_string),
            text,
            blocks,
            bypass_tool_guard: mode == MODE_BYPASS,
            model_slot_override: model_slot,
            project_dir,
            driver_scope_id: Some(driver_scope_id),
            permission_prompter: Some(prompter),
            cancel_token: cancel_token.clone(),
            extras,
        };

        // Spawn ApprovalService polling bridge if executor provides one.
        let bridge_stop = CancellationToken::new();
        let bridge_handle = self.executor.approval_service().map(|svc| {
            let server = Arc::clone(self);
            let sid = session_id.clone();
            let tx = writer_tx.clone();
            let stop = bridge_stop.clone();
            tokio::spawn(async move {
                bridge_approval_loop(server, svc, sid, tx, stop).await;
            })
        });

        let stream_res = self.executor.prompt_stream(req).await;
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                bridge_stop.cancel();
                if let Some(h) = bridge_handle {
                    let _ = h.await;
                }
                self.emit_error_chunk(&session_id, &e.to_string(), writer_tx)
                    .await;
                return Err(acp_to_rpc_error(e));
            }
        };

        let mut tracker = EnvelopeTracker::default();
        let mut was_cancelled = false;
        let mut failed_error: Option<QwenPawError> = None;
        let mut keepalive_interval =
            tokio::time::interval(Duration::from_secs(ACP_KEEPALIVE_SECONDS));
        keepalive_interval.tick().await; // consume immediate first tick

        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    was_cancelled = true;
                    break;
                }
                _ = keepalive_interval.tick() => {
                    self.emit_keepalive(&session_id, writer_tx).await;
                }
                next_item = stream.next() => {
                    let Some(item) = next_item else {
                        break;
                    };
                    match item {
                        Ok(event) => {
                            let updates = agent_event_to_acp_updates(&event, &mut tracker);
                            for upd in updates {
                                send_session_update(&session_id, upd, writer_tx).await;
                            }
                            match event {
                                AgentEvent::Cancelled { .. } => {
                                    was_cancelled = true;
                                    break;
                                }
                                AgentEvent::Error { message, .. } => {
                                    failed_error = Some(QwenPawError::Acp(message));
                                    break;
                                }
                                AgentEvent::EnvelopeEvent(ref ev)
                                    if ev.object.as_deref() == Some("response") =>
                                {
                                    if ev.status == Some(RunStatus::Cancelled) {
                                        was_cancelled = true;
                                        break;
                                    }
                                    if ev.status == Some(RunStatus::Failed) {
                                        failed_error = Some(QwenPawError::Acp(
                                            ev.extra
                                                .get("error")
                                                .map(Value::to_string)
                                                .unwrap_or_else(|| "Workspace failed".to_string()),
                                        ));
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        Err(e) => {
                            failed_error = Some(e);
                            break;
                        }
                    }
                }
            }
        }

        bridge_stop.cancel();
        if let Some(h) = bridge_handle {
            let _ = h.await;
        }
        self.active_prompts.write().await.remove(&session_id);

        if let Some(err) = failed_error {
            self.emit_error_chunk(&session_id, &err.to_string(), writer_tx)
                .await;
            return Err(acp_to_rpc_error(err));
        }

        let stop_reason = if was_cancelled || cancel_token.is_cancelled() {
            "cancelled"
        } else {
            "end_turn"
        };
        Ok(json!({ "stopReason": stop_reason }))
    }

    async fn send_permission_request(
        &self,
        session_id: &str,
        tool_call: Value,
        options: Vec<PermissionOption>,
        writer_tx: &mpsc::Sender<String>,
    ) -> Result<RequestPermissionOutcome> {
        let req_id = format!(
            "perm-{}",
            self.next_outbound_id.fetch_add(1, Ordering::Relaxed)
        );
        let id_key = json_id_key(&Value::String(req_id.clone()));
        let (tx, rx) = oneshot::channel();
        self.outbound_pending
            .lock()
            .await
            .insert(id_key.clone(), tx);

        let frame = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "session/request_permission",
            "params": {
                "sessionId": session_id,
                "toolCall": tool_call,
                "options": options
            }
        })
        .to_string();

        if writer_tx.send(frame).await.is_err() {
            self.outbound_pending.lock().await.remove(&id_key);
            return Err(QwenPawError::Acp(
                "ACP transport closed while requesting permission".to_string(),
            ));
        }

        match rx.await {
            Ok(Ok(result)) => {
                let parsed: RequestPermissionResponse = serde_json::from_value(result)?;
                Ok(parsed.outcome)
            }
            Ok(Err(rpc_err)) => Err(QwenPawError::Acp(rpc_err.message)),
            Err(_) => Err(QwenPawError::Acp(
                "ACP permission request channel dropped".to_string(),
            )),
        }
    }

    async fn advertise_commands(&self, session_id: &str, writer_tx: &mpsc::Sender<String>) {
        let excluded: HashSet<&str> = ["approval", "approve", "deny", "new", "stop"]
            .into_iter()
            .collect();
        let Ok(cmds) = self.executor.available_commands(session_id).await else {
            return;
        };
        let available: Vec<Value> = cmds
            .into_iter()
            .filter(|c| {
                c.category != "daemon"
                    && !excluded.contains(c.name.as_str())
                    && !c.description.is_empty()
            })
            .map(|c| {
                json!({
                    "name": c.name,
                    "description": c.description
                })
            })
            .collect();
        let update = json!({
            "sessionUpdate": "available_commands_update",
            "availableCommands": available
        });
        send_session_update(session_id, update, writer_tx).await;
    }

    async fn emit_error_chunk(
        &self,
        session_id: &str,
        message: &str,
        writer_tx: &mpsc::Sender<String>,
    ) {
        let update = json!({
            "sessionUpdate": "agent_message_chunk",
            "content": { "type": "text", "text": format!("Error: {message}") },
            "_meta": { ACP_ERROR_META_KEY: true }
        });
        send_session_update(session_id, update, writer_tx).await;
    }

    async fn emit_keepalive(&self, session_id: &str, writer_tx: &mpsc::Sender<String>) {
        let update = json!({
            "sessionUpdate": "agent_message_chunk",
            "content": { "type": "text", "text": "" },
            "_meta": { ACP_KEEPALIVE_META_KEY: true }
        });
        send_session_update(session_id, update, writer_tx).await;
    }

    async fn build_config_options(&self, session_id: &str) -> Vec<SessionConfigOptionSelect> {
        let current = self
            .sessions
            .read()
            .await
            .get(session_id)
            .map(|s| s.mode.clone())
            .unwrap_or_else(|| MODE_DEFAULT.to_string());
        vec![SessionConfigOptionSelect {
            r#type: "select".to_string(),
            id: MODE_CONFIG_ID.to_string(),
            name: "Session Mode".to_string(),
            category: "mode".to_string(),
            description: "Controls tool guard and permission behavior. 'Bypass Permissions' disables all security checks.".to_string(),
            current_value: current,
            options: vec![
                SessionConfigSelectOption {
                    value: MODE_DEFAULT.to_string(),
                    name: "Default".to_string(),
                    description: "Normal mode with Tool Guard enabled".to_string(),
                },
                SessionConfigSelectOption {
                    value: MODE_BYPASS.to_string(),
                    name: "Bypass Permissions".to_string(),
                    description: "Skip all tool guard security checks".to_string(),
                },
            ],
        }]
    }

    async fn cancel_all_prompts(&self) {
        let tokens: Vec<(String, CancellationToken)> = self
            .active_prompts
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (sid, tok) in tokens {
            tok.cancel();
            let _ = self.executor.cancel(&sid).await;
        }
    }
}

struct ServerWirePermissionPrompter {
    server: Arc<AcpServer>,
    writer_tx: mpsc::Sender<String>,
}

#[async_trait]
impl AcpPermissionPrompter for ServerWirePermissionPrompter {
    async fn request_permission(
        &self,
        session_id: &str,
        tool_call: Value,
        options: Vec<PermissionOption>,
    ) -> Result<RequestPermissionOutcome> {
        self.server
            .send_permission_request(session_id, tool_call, options, &self.writer_tx)
            .await
    }
}

async fn bridge_approval_loop(
    server: Arc<AcpServer>,
    svc: Arc<ApprovalService>,
    session_id: String,
    writer_tx: mpsc::Sender<String>,
    stop: CancellationToken,
) {
    let mut seen = HashSet::new();
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = interval.tick() => {
                let mut pending = svc.get_pending_by_root_session(&session_id);
                pending.extend(svc.list_pending_by_session(&session_id));
                for item in pending {
                    if !seen.insert(item.request_id.clone()) {
                        continue;
                    }
                    let tool_call = build_approval_tool_call(&item);
                    let options = build_approval_options(&item);
                    let actor = ApprovalActor {
                        session_id: item.session_id.clone(),
                        root_session_id: item.root_session_id.clone(),
                        user_id: item.user_id.clone(),
                        channel: item.channel.clone(),
                        agent_id: item.agent_id.clone(),
                        is_admin: false,
                    };
                    match server
                        .send_permission_request(&session_id, tool_call, options, &writer_tx)
                        .await
                    {
                        Ok(RequestPermissionOutcome::Selected { option_id }) => {
                            let (decision, scope) = match option_id.as_str() {
                                "allow_once" => (ApprovalDecision::Approved, Some(ApprovalScope::Exact)),
                                "allow_always" => (ApprovalDecision::Approved, Some(ApprovalScope::Similar)),
                                _ => (ApprovalDecision::Denied, None),
                            };
                            let _ = svc.resolve_request(&item.request_id, decision, scope, Some(&actor));
                        }
                        Ok(RequestPermissionOutcome::Cancelled) | Err(_) => {
                            let _ = svc.resolve_request(&item.request_id, ApprovalDecision::Denied, None, Some(&actor));
                        }
                    }
                }
            }
        }
    }
}

fn build_approval_tool_call(pending: &PendingApproval) -> Value {
    let lowered = pending.tool_name.to_ascii_lowercase();
    let kind = if lowered.contains("shell")
        || lowered.contains("command")
        || lowered.contains("execute")
    {
        "execute"
    } else {
        "other"
    };
    let raw_input = pending
        .extra
        .get("tool_call")
        .and_then(|tc| tc.get("input"))
        .cloned();
    let meta = json!({
        ACP_APPROVAL_EXPIRES_AT_META_KEY: pending.created_at + pending.timeout_seconds
    });
    json!({
        "toolCallId": pending.request_id,
        "title": format!("{} requires approval ({})", pending.tool_name, pending.severity),
        "kind": kind,
        "rawInput": raw_input,
        "_meta": meta
    })
}

fn build_approval_options(pending: &PendingApproval) -> Vec<PermissionOption> {
    let disp = approval_display_fields(pending);
    if disp.is_generalized
        && !disp.similar_target.is_empty()
        && disp.similar_target != disp.exact_target
    {
        vec![
            PermissionOption {
                option_id: "allow_once".to_string(),
                name: "Allow Exact This Session".to_string(),
                kind: "allow_once".to_string(),
            },
            PermissionOption {
                option_id: "allow_always".to_string(),
                name: "Allow Pattern This Session".to_string(),
                kind: "allow_always".to_string(),
            },
            PermissionOption {
                option_id: "deny".to_string(),
                name: "Deny".to_string(),
                kind: "reject_once".to_string(),
            },
        ]
    } else {
        vec![
            PermissionOption {
                option_id: "allow_once".to_string(),
                name: "Allow Exact This Session".to_string(),
                kind: "allow_once".to_string(),
            },
            PermissionOption {
                option_id: "deny".to_string(),
                name: "Deny".to_string(),
                kind: "reject_once".to_string(),
            },
        ]
    }
}

#[derive(Default)]
struct EnvelopeTracker {
    reasoning_msg_ids: HashSet<String>,
    streamed_text_msg_ids: HashSet<String>,
    active_tool_calls: HashMap<String, String>,
}

fn agent_event_to_acp_updates(event: &AgentEvent, tracker: &mut EnvelopeTracker) -> Vec<Value> {
    match event {
        AgentEvent::ThinkingDelta { delta, .. } if !delta.is_empty() => vec![json!({
            "sessionUpdate": "agent_thought_chunk",
            "content": { "type": "text", "text": delta }
        })],
        AgentEvent::TextDelta { delta, .. } if !delta.is_empty() => vec![json!({
            "sessionUpdate": "agent_message_chunk",
            "content": { "type": "text", "text": delta }
        })],
        AgentEvent::ToolCallStart {
            call_id,
            name,
            arguments,
        } => {
            tracker
                .active_tool_calls
                .insert(call_id.clone(), name.clone());
            let raw_input = serde_json::from_str::<Value>(arguments)
                .unwrap_or_else(|_| Value::String(arguments.clone()));
            vec![json!({
                "sessionUpdate": "tool_call",
                "toolCallId": call_id,
                "title": name,
                "status": "in_progress",
                "rawInput": raw_input
            })]
        }
        AgentEvent::ToolCallDelta { call_id, .. } => {
            if let Some(cid) = call_id {
                vec![json!({
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": cid,
                    "status": "in_progress"
                })]
            } else {
                Vec::new()
            }
        }
        AgentEvent::ToolCallResult {
            call_id,
            output,
            is_error,
            ..
        } => {
            tracker.active_tool_calls.remove(call_id);
            let status = if *is_error { "failed" } else { "completed" };
            vec![json!({
                "sessionUpdate": "tool_call_update",
                "toolCallId": call_id,
                "status": status,
                "content": [{
                    "type": "content",
                    "content": { "type": "text", "text": output }
                }],
                "rawOutput": output
            })]
        }
        AgentEvent::TurnComplete {
            usage: Some(usage), ..
        } => build_usage_updates(usage),
        AgentEvent::EnvelopeEvent(ev) => envelope_to_acp_updates(ev, tracker),
        _ => Vec::new(),
    }
}

fn build_usage_updates(usage: &TokenUsageRecord) -> Vec<Value> {
    let used = usage.prompt_tokens;
    let size = 0u64;
    let usage_obj = json!({
        "inputTokens": usage.prompt_tokens,
        "outputTokens": usage.completion_tokens,
        "totalTokens": usage.total_tokens(),
        "model": usage.model,
        "contextSize": size,
        "compactRatio": Value::Null
    });
    let chunk_meta = json!({ "usage": usage_obj });
    let usage_update = json!({
        "sessionUpdate": "usage_update",
        "used": used,
        "size": size
    });
    vec![
        json!({
            "sessionUpdate": "agent_message_chunk",
            "content": { "type": "text", "text": "" },
            "_meta": chunk_meta
        }),
        usage_update,
    ]
}

fn envelope_to_acp_updates(ev: &Event, tracker: &mut EnvelopeTracker) -> Vec<Value> {
    let obj = ev.object.as_deref().unwrap_or("");
    if obj == "content" {
        let text = ev.extra.get("text").and_then(Value::as_str).unwrap_or("");
        if text.is_empty() {
            return Vec::new();
        }
        let msg_id = ev.extra.get("msg_id").and_then(Value::as_str);
        let is_delta = ev
            .extra
            .get("delta")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(mid) = msg_id {
            if is_delta {
                tracker.streamed_text_msg_ids.insert(mid.to_string());
            } else if tracker.streamed_text_msg_ids.contains(mid) {
                return Vec::new();
            }
            if tracker.reasoning_msg_ids.contains(mid) {
                return vec![json!({
                    "sessionUpdate": "agent_thought_chunk",
                    "content": { "type": "text", "text": text }
                })];
            }
        }
        return vec![json!({
            "sessionUpdate": "agent_message_chunk",
            "content": { "type": "text", "text": text }
        })];
    }

    if obj == "message" {
        let msg_type = ev.extra.get("type").and_then(Value::as_str).unwrap_or("");
        let msg_id = ev.extra.get("id").and_then(Value::as_str);
        if msg_type == "reasoning" {
            if let Some(mid) = msg_id {
                tracker.reasoning_msg_ids.insert(mid.to_string());
            }
            return Vec::new();
        }
        if msg_type == "heartbeat" {
            return tracker
                .active_tool_calls
                .keys()
                .map(|cid| {
                    json!({
                        "sessionUpdate": "tool_call_update",
                        "toolCallId": cid,
                        "status": "in_progress"
                    })
                })
                .collect();
        }
        if msg_type == "plugin_call" && ev.status == Some(RunStatus::Completed) {
            if let Some(arr) = ev.extra.get("content").and_then(Value::as_array) {
                for item in arr {
                    if let Some(data) = item.get("data").and_then(Value::as_object) {
                        let raw_cid = data.get("call_id").and_then(Value::as_str).unwrap_or("");
                        let call_id = if raw_cid.is_empty() {
                            Uuid::new_v4().simple().to_string()[..8].to_string()
                        } else {
                            raw_cid.to_string()
                        };
                        let name = data
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("tool")
                            .to_string();
                        if !raw_cid.is_empty() {
                            tracker
                                .active_tool_calls
                                .insert(call_id.clone(), name.clone());
                        }
                        let raw_input = data.get("arguments").cloned().unwrap_or(Value::Null);
                        return vec![json!({
                            "sessionUpdate": "tool_call",
                            "toolCallId": call_id,
                            "title": name,
                            "status": "in_progress",
                            "rawInput": raw_input
                        })];
                    }
                }
            }
        }
        if msg_type == "plugin_call_output" && ev.status == Some(RunStatus::Completed) {
            if let Some(arr) = ev.extra.get("content").and_then(Value::as_array) {
                for item in arr {
                    if let Some(data) = item.get("data").and_then(Value::as_object) {
                        let raw_cid = data.get("call_id").and_then(Value::as_str).unwrap_or("");
                        let call_id = if raw_cid.is_empty() {
                            Uuid::new_v4().simple().to_string()[..8].to_string()
                        } else {
                            raw_cid.to_string()
                        };
                        tracker.active_tool_calls.remove(&call_id);
                        let state = data
                            .get("state")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let status = if matches!(
                            state.as_str(),
                            "cancelled" | "denied" | "error" | "failed" | "interrupted"
                        ) {
                            "failed"
                        } else {
                            "completed"
                        };
                        let out_text = data
                            .get("output")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        return vec![json!({
                            "sessionUpdate": "tool_call_update",
                            "toolCallId": call_id,
                            "status": status,
                            "content": [{
                                "type": "content",
                                "content": { "type": "text", "text": out_text }
                            }],
                            "rawOutput": data.get("output").cloned().unwrap_or(Value::Null)
                        })];
                    }
                }
            }
        }
    }
    Vec::new()
}

async fn send_session_update(session_id: &str, update: Value, writer_tx: &mpsc::Sender<String>) {
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": update
        }
    })
    .to_string();
    let _ = writer_tx.send(notif).await;
}

fn jsonrpc_response_frame(id: Value, res: std::result::Result<Value, JsonRpcError>) -> String {
    match res {
        Ok(result) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        })
        .to_string(),
        Err(err) => {
            let mut err_obj = json!({
                "code": err.code,
                "message": err.message
            });
            if let Some(data) = err.data {
                err_obj["data"] = data;
            }
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": err_obj
            })
            .to_string()
        }
    }
}

fn json_id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => other.to_string(),
    }
}

fn invalid_params_error(msg: &str) -> JsonRpcError {
    JsonRpcError {
        code: -32602,
        message: msg.to_string(),
        data: None,
    }
}

fn internal_rpc_error(err: impl ToString) -> JsonRpcError {
    JsonRpcError {
        code: -32603,
        message: err.to_string(),
        data: None,
    }
}

fn acp_to_rpc_error(err: QwenPawError) -> JsonRpcError {
    let code = match err {
        QwenPawError::Validation(_) => -32602,
        _ => -32603,
    };
    JsonRpcError {
        code,
        message: err.to_string(),
        data: None,
    }
}

// ---------------------------------------------------------------------------
// Host-side AcpHostedClient & AcpService
// ---------------------------------------------------------------------------

/// Async callback receiving normalized ACP client events `(payload, is_last)`.
pub type AcpMessageCallback =
    Arc<dyn Fn(Value, bool) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Outcome returned by [`AcpService::run_turn`] and [`AcpService::resume_permission`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AcpTurnOutcome {
    Completed {
        #[serde(default)]
        event: Option<Value>,
    },
    PermissionRequired {
        suspended_permission: Box<SuspendedPermission>,
        #[serde(default)]
        event: Option<Value>,
    },
}

/// Host-side ACP client callback state managing delta accumulation, tool call
/// tracking, and suspended/auto-approved permission handling.
pub struct AcpHostedClient {
    pub agent_name: String,
    pub tool_parse_mode: String,
    pub trusted: bool,
    inner: Mutex<HostedClientState>,
    permission_watch: tokio::sync::watch::Sender<u64>,
}

struct HostedClientState {
    permission_adapter: AcpPermissionAdapter,
    on_message: Option<AcpMessageCallback>,
    assistant_text: String,
    emitted_assistant_text: String,
    tool_calls: HashMap<String, Value>,
    pending_permission: Option<SuspendedPermission>,
    permission_tx: Option<oneshot::Sender<RequestPermissionResponse>>,
}

impl AcpHostedClient {
    pub fn new(
        agent_name: impl Into<String>,
        agent_config: &ACPAgentConfig,
        cwd: impl AsRef<Path>,
    ) -> Self {
        let (permission_watch, _) = tokio::sync::watch::channel(0u64);
        Self {
            agent_name: agent_name.into(),
            tool_parse_mode: agent_config.tool_parse_mode.clone(),
            trusted: agent_config.trusted,
            inner: Mutex::new(HostedClientState {
                permission_adapter: AcpPermissionAdapter::new(cwd, agent_config.trusted),
                on_message: None,
                assistant_text: String::new(),
                emitted_assistant_text: String::new(),
                tool_calls: HashMap::new(),
                pending_permission: None,
                permission_tx: None,
            }),
            permission_watch,
        }
    }

    pub async fn update_cwd(&self, cwd: impl AsRef<Path>) {
        let mut st = self.inner.lock().await;
        st.permission_adapter = AcpPermissionAdapter::new(cwd, self.trusted);
    }

    pub async fn start_prompt(&self, on_message: Option<AcpMessageCallback>) {
        let mut st = self.inner.lock().await;
        st.on_message = on_message;
        st.assistant_text.clear();
        st.emitted_assistant_text.clear();
        st.tool_calls.clear();
        st.pending_permission = None;
        st.permission_tx = None;
    }

    pub async fn resume_prompt(&self, on_message: Option<AcpMessageCallback>) {
        let mut st = self.inner.lock().await;
        st.on_message = on_message;
    }

    pub async fn pending_permission(&self) -> Option<SuspendedPermission> {
        self.inner.lock().await.pending_permission.clone()
    }

    pub async fn wait_for_permission_request(&self) {
        let mut rx = self.permission_watch.subscribe();
        loop {
            if self.inner.lock().await.pending_permission.is_some() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub async fn resolve_permission(&self, option_id: &str) -> Result<()> {
        let (resp, tx) = {
            let mut st = self.inner.lock().await;
            let Some(pending) = st.pending_permission.take() else {
                return Err(QwenPawError::Acp(
                    "No pending ACP permission request.".to_string(),
                ));
            };
            let Some(selected) = st
                .permission_adapter
                .resolve_option_by_id(&pending.options, option_id)
                .cloned()
            else {
                st.pending_permission = Some(pending);
                return Err(QwenPawError::Validation(
                    "respond requires the exact selected permission option id from the provided options."
                        .to_string(),
                ));
            };
            let resp = st.permission_adapter.selected_response(Some(&selected));
            let tx = st.permission_tx.take();
            (resp, tx)
        };
        if let Some(sender) = tx {
            let _ = sender.send(resp);
        }
        Ok(())
    }

    pub async fn emit_permission_resolved(&self) {
        self.emit_message(
            json!({
                "type": "status",
                "status": "permission_resolved",
                "summary": "Permission resolved, resuming execution."
            }),
            true,
        )
        .await;
    }

    pub async fn flush_assistant_text(&self) {
        let (delta, cb) = {
            let mut st = self.inner.lock().await;
            if st.assistant_text.is_empty() || st.assistant_text == st.emitted_assistant_text {
                return;
            }
            let delta = st.assistant_text[st.emitted_assistant_text.len()..].to_string();
            if delta.is_empty() {
                return;
            }
            st.emitted_assistant_text = st.assistant_text.clone();
            (delta, st.on_message.clone())
        };
        if let Some(callback) = cb {
            callback(
                json!({ "type": "text", "text": delta, "is_chunk": false }),
                false,
            )
            .await;
        }
    }

    pub async fn finish_prompt(&self) -> Option<Value> {
        self.flush_assistant_text().await;
        let st = self.inner.lock().await;
        if st.assistant_text.is_empty() {
            None
        } else {
            Some(json!({
                "type": "text",
                "text": st.assistant_text,
                "is_chunk": false
            }))
        }
    }

    pub async fn handle_session_update(&self, update: &Value) {
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .unwrap_or("");
        match kind {
            "agent_message_chunk" => {
                if let Some(text) = update
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .and_then(Value::as_str)
                {
                    let mut st = self.inner.lock().await;
                    merge_assistant_text(&mut st.assistant_text, text);
                }
            }
            "agent_thought_chunk" => {
                self.flush_assistant_text().await;
            }
            "tool_call" | "tool_call_update" => {
                self.flush_assistant_text().await;
                let call_id = update
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if call_id.is_empty() {
                    return;
                }
                let event = {
                    let mut st = self.inner.lock().await;
                    let merged = merge_tool_state(st.tool_calls.get(&call_id), update);
                    st.tool_calls.insert(call_id.clone(), merged.clone());
                    let title = merged
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let tool_kind = merged
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("other")
                        .to_string();
                    let status = merged
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("pending")
                        .to_string();
                    let ev_type = if kind == "tool_call" || self.tool_parse_mode == "update_detail"
                    {
                        "tool_start"
                    } else if matches!(status.as_str(), "completed" | "failed") {
                        "tool_end"
                    } else {
                        "tool_update"
                    };
                    let mut ev = json!({
                        "type": ev_type,
                        "name": title,
                        "call_id": call_id,
                        "title": title,
                        "kind": tool_kind,
                        "status": status,
                        "detail": title
                    });
                    if let Some(raw_out) = merged.get("rawOutput").filter(|v| !v.is_null()) {
                        ev["summary"] = if let Some(s) = raw_out.as_str() {
                            Value::String(s.to_string())
                        } else {
                            Value::String(raw_out.to_string())
                        };
                    }
                    ev
                };
                self.emit_message(event, true).await;
            }
            _ => {}
        }
    }

    pub async fn handle_request_permission(
        &self,
        tool_call: Value,
        options: Vec<Value>,
    ) -> RequestPermissionResponse {
        self.flush_assistant_text().await;

        let call_id = tool_call
            .get("toolCallId")
            .or_else(|| tool_call.get("tool_call_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        enum Decision {
            Immediate(RequestPermissionResponse),
            HardBlocked(SuspendedPermission),
            Suspend(
                SuspendedPermission,
                oneshot::Receiver<RequestPermissionResponse>,
            ),
        }

        let decision = {
            let mut st = self.inner.lock().await;
            let prior = st.tool_calls.get(&call_id);
            let hard_blocked = st.permission_adapter.is_hard_blocked(&tool_call, prior);
            let suspended = st.permission_adapter.build_suspended_permission(
                &self.agent_name,
                &tool_call,
                &options,
                prior,
            );
            if hard_blocked {
                Decision::HardBlocked(suspended)
            } else if self.trusted {
                if let Some(selected) = st.permission_adapter.pick_allow_option(&suspended.options)
                {
                    Decision::Immediate(st.permission_adapter.selected_response(Some(selected)))
                } else {
                    let (tx, rx) = oneshot::channel();
                    st.pending_permission = Some(suspended.clone());
                    st.permission_tx = Some(tx);
                    Decision::Suspend(suspended, rx)
                }
            } else {
                let (tx, rx) = oneshot::channel();
                st.pending_permission = Some(suspended.clone());
                st.permission_tx = Some(tx);
                Decision::Suspend(suspended, rx)
            }
        };

        match decision {
            Decision::Immediate(resp) => resp,
            Decision::HardBlocked(suspended) => {
                self.emit_message(
                    json!({
                        "type": "status",
                        "status": "permission_cancelled",
                        "summary": "The command matched an ACP hard-block rule and was prevented from running.",
                        "tool_kind": suspended.tool_kind,
                        "tool_name": suspended.tool_name
                    }),
                    true,
                )
                .await;
                RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                }
            }
            Decision::Suspend(suspended, rx) => {
                self.emit_message(
                    json!({
                        "type": "permission_request",
                        "title": suspended.summary.clone().unwrap_or_else(|| suspended.tool_name.clone()),
                        "options": suspended.options,
                        "tool_kind": suspended.tool_kind,
                        "tool_name": suspended.tool_name
                    }),
                    true,
                )
                .await;
                self.permission_watch
                    .send_modify(|v| *v = v.wrapping_add(1));
                let resp = rx.await.unwrap_or(RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                });
                let mut st = self.inner.lock().await;
                st.pending_permission = None;
                st.permission_tx = None;
                resp
            }
        }
    }

    async fn emit_message(&self, payload: Value, is_last: bool) {
        let cb = self.inner.lock().await.on_message.clone();
        if let Some(callback) = cb {
            callback(payload, is_last).await;
        }
    }
}

fn merge_assistant_text(buf: &mut String, incoming: &str) {
    if incoming.is_empty() || incoming == buf.as_str() {
        return;
    }
    if buf.is_empty() || incoming.starts_with(buf.as_str()) {
        *buf = incoming.to_string();
        return;
    }
    let max_overlap = buf.len().min(incoming.len());
    for size in (1..=max_overlap).rev() {
        if incoming.is_char_boundary(size) && buf.ends_with(&incoming[..size]) {
            buf.push_str(&incoming[size..]);
            return;
        }
    }
    buf.push_str(incoming);
}

fn merge_tool_state(existing: Option<&Value>, update: &Value) -> Value {
    let Some(mut base) = existing.and_then(Value::as_object).cloned() else {
        return update.clone();
    };
    if let Some(obj) = update.as_object() {
        for (k, v) in obj {
            if !is_blank_value(v) {
                base.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(base)
}

// ---------------------------------------------------------------------------
// Node Runtime Helper (node_runtime.py parity)
// ---------------------------------------------------------------------------

/// Build process environment for external ACP agent subprocesses without mutating global env.
pub fn build_acp_process_env(
    base_env: &BTreeMap<String, String>,
    configured_node_path: &str,
    working_dir: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut env = base_env.clone();
    let trimmed_node = configured_node_path.trim();
    if !trimmed_node.is_empty() {
        let p = Path::new(trimmed_node);
        let dir = if p.is_dir() { Some(p) } else { p.parent() };
        if let Some(node_dir) = dir {
            let path_key = env
                .keys()
                .find(|k| k.eq_ignore_ascii_case("path"))
                .cloned()
                .unwrap_or_else(|| {
                    if cfg!(windows) {
                        "Path".to_string()
                    } else {
                        "PATH".to_string()
                    }
                });
            let sep = if cfg!(windows) { ";" } else { ":" };
            let new_val = match env.get(&path_key) {
                Some(old) if !old.is_empty() => format!("{}{sep}{old}", node_dir.display()),
                _ => node_dir.to_string_lossy().into_owned(),
            };
            env.insert(path_key, new_val);
        }
    }
    if let Some(ws) = working_dir {
        env.entry(NPM_CACHE_ENV.to_string())
            .or_insert_with(|| ws.join("npm-cache").to_string_lossy().into_owned());
    }
    env
}

// ---------------------------------------------------------------------------
// AcpService (ProcessSpawner-backed External ACP Client Service)
// ---------------------------------------------------------------------------

/// Parameters for [`AcpService::run_turn`].
#[derive(Clone)]
pub struct AcpRunTurnRequest {
    pub chat_id: String,
    pub agent: String,
    pub prompt_blocks: Vec<AcpContentBlock>,
    pub cwd: PathBuf,
    pub on_message: Option<AcpMessageCallback>,
    pub restart: bool,
    pub require_existing: bool,
}

struct AcpConversation {
    chat_id: String,
    agent: String,
    acp_session_id: String,
    cwd: PathBuf,
    client: Arc<AcpHostedClient>,
    transport: Arc<AcpClientTransport>,
    turn_lock: Arc<Mutex<()>>,
    prompt_handle: Mutex<Option<JoinHandle<Result<Value>>>>,
}

struct AcpClientTransport {
    child: Arc<std::sync::Mutex<Box<dyn InteractiveProcess>>>,
    pending_requests: Arc<Mutex<HashMap<String, oneshot::Sender<Result<Value>>>>>,
    next_id: AtomicU64,
    closed: CancellationToken,
    reader_handle: Mutex<Option<JoinHandle<()>>>,
}

impl AcpClientTransport {
    fn spawn_over_process(
        child: Box<dyn InteractiveProcess>,
        client: Arc<AcpHostedClient>,
    ) -> Arc<Self> {
        let child_arc = Arc::new(std::sync::Mutex::new(child));
        let pending_requests: Arc<Mutex<HashMap<String, oneshot::Sender<Result<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = CancellationToken::new();

        let transport = Arc::new(Self {
            child: Arc::clone(&child_arc),
            pending_requests: Arc::clone(&pending_requests),
            next_id: AtomicU64::new(1),
            closed: closed.clone(),
            reader_handle: Mutex::new(None),
        });

        let weak_transport = Arc::downgrade(&transport);
        let handle = tokio::spawn(async move {
            let mut buffer = String::new();
            while !closed.is_cancelled() {
                let child_clone = Arc::clone(&child_arc);
                let chunk_res = tokio::task::spawn_blocking(move || {
                    let mut guard = child_clone
                        .lock()
                        .map_err(|_| QwenPawError::Acp("ACP process lock poisoned".to_string()))?;
                    guard.read_chunk_timeout(Duration::from_millis(15))
                })
                .await;

                match chunk_res {
                    Ok(Ok(Some(chunk))) => {
                        if chunk.is_empty() {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        buffer.push_str(&String::from_utf8_lossy(&chunk));
                        while let Some(pos) = buffer.find('\n') {
                            let raw_line: String = buffer.drain(..=pos).collect();
                            let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
                            if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
                                continue;
                            }
                            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                                continue;
                            };
                            if let Some(t) = weak_transport.upgrade() {
                                t.handle_incoming_message(msg, &client).await;
                            }
                        }
                    }
                    Ok(Ok(None)) => {
                        let trimmed = buffer.trim_end_matches(['\r', '\n']).trim();
                        if trimmed.starts_with('{') && trimmed.ends_with('}') {
                            if let Ok(msg) = serde_json::from_str::<Value>(trimmed) {
                                if let Some(t) = weak_transport.upgrade() {
                                    t.handle_incoming_message(msg, &client).await;
                                }
                            }
                        }
                        break;
                    }
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            // Fail any remaining pending requests on transport exit
            let mut guard = pending_requests.lock().await;
            for (_, tx) in guard.drain() {
                let _ = tx.send(Err(QwenPawError::Acp(
                    "ACP process closed before responding".to_string(),
                )));
            }
        });

        if let Ok(mut rh) = transport.reader_handle.try_lock() {
            *rh = Some(handle);
        }
        transport
    }

    async fn handle_incoming_message(self: &Arc<Self>, msg: Value, client: &Arc<AcpHostedClient>) {
        let method = msg.get("method").and_then(Value::as_str);
        let id = msg.get("id");

        if method.is_none() {
            if let Some(req_id) = id {
                let key = json_id_key(req_id);
                if let Some(tx) = self.pending_requests.lock().await.remove(&key) {
                    if let Some(err) = msg.get("error") {
                        let m = err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("ACP error")
                            .to_string();
                        let _ = tx.send(Err(QwenPawError::Acp(m)));
                    } else {
                        let _ =
                            tx.send(Ok(msg.get("result").cloned().unwrap_or_else(|| json!({}))));
                    }
                }
            }
            return;
        }

        let m = method.unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        match m {
            "session/update" => {
                if let Some(update) = params.get("update") {
                    client.handle_session_update(update).await;
                }
            }
            "session/request_permission" => {
                let req_id = id.cloned();
                let tool_call = params.get("toolCall").cloned().unwrap_or_else(|| json!({}));
                let options = params
                    .get("options")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let client_clone = Arc::clone(client);
                let self_clone = Arc::clone(self);
                tokio::spawn(async move {
                    let resp = client_clone
                        .handle_request_permission(tool_call, options)
                        .await;
                    if let Some(rid) = req_id {
                        let frame = json!({
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": resp
                        });
                        let _ = self_clone.write_json(&frame);
                    }
                });
            }
            _ => {
                if let Some(rid) = id {
                    let frame = json!({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "error": {
                            "code": -32601,
                            "message": format!("Unsupported ACP extension method: {m}")
                        }
                    });
                    let _ = self.write_json(&frame);
                }
            }
        }
    }

    fn write_json(&self, val: &Value) -> Result<()> {
        let mut line = serde_json::to_string(val)?;
        line.push('\n');
        let mut guard = self
            .child
            .lock()
            .map_err(|_| QwenPawError::Acp("ACP process lock poisoned".to_string()))?;
        guard.write(line.as_bytes())?;
        Ok(())
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let req_id = json!(self.next_id.fetch_add(1, Ordering::Relaxed));
        let key = json_id_key(&req_id);
        let (tx, rx) = oneshot::channel();
        self.pending_requests.lock().await.insert(key.clone(), tx);

        let frame = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        if let Err(e) = self.write_json(&frame) {
            self.pending_requests.lock().await.remove(&key);
            return Err(e);
        }

        rx.await
            .map_err(|_| QwenPawError::Acp("ACP transport closed".to_string()))?
    }

    fn notify(&self, method: &str, params: Value) -> Result<()> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        self.write_json(&frame)
    }

    fn is_alive(&self) -> bool {
        if self.closed.is_cancelled() {
            return false;
        }
        self.child
            .lock()
            .ok()
            .and_then(|mut c| c.try_wait().ok().flatten())
            .is_none()
    }

    async fn close(&self) {
        self.closed.cancel();
        if let Ok(mut guard) = self.child.lock() {
            let _ = guard.kill();
        }
        if let Some(h) = self.reader_handle.lock().await.take() {
            let _ = h.await;
        }
    }
}

type AcpSessionMap = HashMap<(String, String), Arc<AcpConversation>>;

/// Host-side ACP external agent service using [`qwenpaw_sandbox::ProcessSpawner`].
#[derive(Clone)]
pub struct AcpService {
    pub spawner: Arc<dyn ProcessSpawner>,
    pub config: ACPConfig,
    pub agent_id: Option<String>,
    sessions: Arc<Mutex<AcpSessionMap>>,
}

impl Default for AcpService {
    fn default() -> Self {
        Self::new(Arc::new(PortablePtySpawner::new()))
    }
}

impl AcpService {
    pub fn new(spawner: Arc<dyn ProcessSpawner>) -> Self {
        Self {
            spawner,
            config: ACPConfig::default(),
            agent_id: None,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_config(
        spawner: Arc<dyn ProcessSpawner>,
        config: ACPConfig,
        agent_id: Option<String>,
    ) -> Self {
        Self {
            spawner,
            config,
            agent_id,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_acp_config(mut self, config: ACPConfig) -> Self {
        self.config = config;
        self
    }

    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    pub async fn run_turn(&self, req: AcpRunTurnRequest) -> Result<AcpTurnOutcome> {
        if req.restart {
            self.close_chat_session(&req.chat_id, &req.agent).await?;
        }

        let conv = self
            .get_or_create_session(&req.chat_id, &req.agent, &req.cwd, req.require_existing)
            .await?;

        let _turn_guard = conv.turn_lock.lock().await;
        if conv.client.pending_permission().await.is_some() {
            return Err(QwenPawError::Acp(format!(
                "Session {} is waiting for permission",
                conv.acp_session_id
            )));
        }
        {
            let ph = conv.prompt_handle.lock().await;
            if ph.as_ref().is_some_and(|h| !h.is_finished()) {
                return Err(QwenPawError::Acp(format!(
                    "Session {} is already processing a turn",
                    conv.acp_session_id
                )));
            }
        }

        conv.client.update_cwd(&req.cwd).await;
        conv.client.start_prompt(req.on_message.clone()).await;

        let transport = Arc::clone(&conv.transport);
        let sid = conv.acp_session_id.clone();
        let blocks = req.prompt_blocks;
        let handle = tokio::spawn(async move {
            transport
                .call(
                    "session/prompt",
                    json!({
                        "sessionId": sid,
                        "prompt": blocks
                    }),
                )
                .await
        });
        *conv.prompt_handle.lock().await = Some(handle);

        self.wait_for_prompt_outcome(&conv).await
    }

    pub async fn resume_permission(
        &self,
        acp_session_id: &str,
        option_id: &str,
        on_message: Option<AcpMessageCallback>,
    ) -> Result<AcpTurnOutcome> {
        let conv = self
            .find_session_by_acp_id(acp_session_id)
            .await
            .ok_or_else(|| QwenPawError::Acp(format!("Session not found: {acp_session_id}")))?;

        if conv.client.pending_permission().await.is_none() {
            return Err(QwenPawError::Acp(format!(
                "Session {acp_session_id} has no pending permission request"
            )));
        }
        if conv
            .prompt_handle
            .lock()
            .await
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
        {
            return Err(QwenPawError::Acp(format!(
                "Session {acp_session_id} is not awaiting permission resume"
            )));
        }

        let _turn_guard = conv.turn_lock.lock().await;
        conv.client.resume_prompt(on_message).await;
        conv.client.resolve_permission(option_id).await?;
        conv.client.emit_permission_resolved().await;
        self.wait_for_prompt_outcome(&conv).await
    }

    pub async fn cancel_turn(&self, chat_id: &str, agent: &str) -> Result<bool> {
        let Some(conv) = self.get_session(chat_id, agent).await else {
            return Ok(false);
        };
        let handle_opt = conv.prompt_handle.lock().await.take();
        let Some(mut handle) = handle_opt else {
            return Ok(false);
        };
        if handle.is_finished() {
            return Ok(true);
        }
        for _ in 0..3 {
            if conv
                .transport
                .notify(
                    "session/cancel",
                    json!({ "sessionId": conv.acp_session_id }),
                )
                .is_err()
            {
                return Ok(false);
            }
            if let Ok(res) = tokio::time::timeout(Duration::from_millis(500), &mut handle).await {
                let _ = res;
                return Ok(true);
            }
        }
        let finished = handle.is_finished();
        if !finished {
            *conv.prompt_handle.lock().await = Some(handle);
        }
        Ok(finished)
    }

    pub async fn close_chat_session(&self, chat_id: &str, agent: &str) -> Result<()> {
        let removed = self
            .sessions
            .lock()
            .await
            .remove(&(chat_id.to_string(), agent.to_string()));
        if let Some(conv) = removed {
            self.close_conversation(&conv).await;
        }
        Ok(())
    }

    pub async fn close_all_sessions(&self) -> Result<()> {
        let list: Vec<Arc<AcpConversation>> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for conv in list {
            self.close_conversation(&conv).await;
        }
        Ok(())
    }

    pub async fn get_pending_permission(
        &self,
        chat_id: &str,
        agent: &str,
    ) -> Option<SuspendedPermission> {
        let conv = self.get_session(chat_id, agent).await?;
        conv.client.pending_permission().await
    }

    async fn get_session(&self, chat_id: &str, agent: &str) -> Option<Arc<AcpConversation>> {
        self.sessions
            .lock()
            .await
            .get(&(chat_id.to_string(), agent.to_string()))
            .cloned()
    }

    async fn find_session_by_acp_id(&self, acp_session_id: &str) -> Option<Arc<AcpConversation>> {
        self.sessions
            .lock()
            .await
            .values()
            .find(|c| c.acp_session_id == acp_session_id)
            .cloned()
    }

    fn get_agent_config(&self, agent: &str) -> Result<ACPAgentConfig> {
        let cfg = self
            .config
            .agents
            .get(agent)
            .ok_or_else(|| QwenPawError::Config(format!("Unknown ACP agent: {agent}")))?;
        if !cfg.enabled {
            return Err(QwenPawError::Config(format!(
                "ACP agent '{agent}' is disabled"
            )));
        }
        Ok(cfg.clone())
    }

    async fn get_or_create_session(
        &self,
        chat_id: &str,
        agent: &str,
        cwd: &Path,
        require_existing: bool,
    ) -> Result<Arc<AcpConversation>> {
        let agent_cfg = self.get_agent_config(agent)?;
        if let Some(existing) = self.get_session(chat_id, agent).await {
            if existing.transport.is_alive() {
                return Ok(existing);
            }
            self.close_chat_session(chat_id, agent).await?;
            if require_existing {
                return Err(QwenPawError::Acp(format!(
                    "ACP session for runner '{agent}' is no longer active; call start first"
                )));
            }
        } else if require_existing {
            return Err(QwenPawError::Acp(format!(
                "no bound ACP session found for runner '{agent}' in current chat"
            )));
        }

        let conv = self
            .open_conversation(chat_id, agent, cwd, &agent_cfg)
            .await?;
        self.sessions
            .lock()
            .await
            .insert((chat_id.to_string(), agent.to_string()), Arc::clone(&conv));
        Ok(conv)
    }

    async fn open_conversation(
        &self,
        chat_id: &str,
        agent: &str,
        cwd: &Path,
        agent_cfg: &ACPAgentConfig,
    ) -> Result<Arc<AcpConversation>> {
        let client = Arc::new(AcpHostedClient::new(agent, agent_cfg, cwd));
        let mut base_env: BTreeMap<String, String> = std::env::vars().collect();
        for (k, v) in &agent_cfg.env {
            base_env.insert(k.clone(), v.clone());
        }
        let proc_env = build_acp_process_env(&base_env, &self.config.node_path, None);

        let mut spec = SpawnSpec::new(agent_cfg.command.clone(), agent_cfg.args.clone())
            .with_cwd(cwd.to_path_buf());
        for (k, v) in proc_env {
            spec = spec.with_env(k, v);
        }

        let child = self.spawner.spawn_interactive(spec, 120, 40).await?;
        let transport = AcpClientTransport::spawn_over_process(child, Arc::clone(&client));

        let init_res = transport
            .call(
                "initialize",
                json!({
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {},
                    "clientInfo": {
                        "name": "qwenpaw-acp-service",
                        "version": QWENPAW_VERSION
                    }
                }),
            )
            .await;

        let init_val = match init_res {
            Ok(v) => v,
            Err(e) => {
                transport.close().await;
                return Err(e);
            }
        };

        let proto = init_val
            .get("protocolVersion")
            .and_then(Value::as_u64)
            .unwrap_or(ACP_PROTOCOL_VERSION as u64);
        if proto != ACP_PROTOCOL_VERSION as u64 {
            transport.close().await;
            return Err(QwenPawError::Acp(format!("Protocol mismatch: {proto}")));
        }

        let sess_val = match transport
            .call(
                "session/new",
                json!({ "cwd": cwd.to_string_lossy().as_ref() }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                transport.close().await;
                return Err(e);
            }
        };
        let acp_session_id = sess_val
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| QwenPawError::Acp("ACP new_session missing sessionId".to_string()))?
            .to_string();

        Ok(Arc::new(AcpConversation {
            chat_id: chat_id.to_string(),
            agent: agent.to_string(),
            acp_session_id,
            cwd: cwd.to_path_buf(),
            client,
            transport,
            turn_lock: Arc::new(Mutex::new(())),
            prompt_handle: Mutex::new(None),
        }))
    }

    async fn wait_for_prompt_outcome(&self, conv: &Arc<AcpConversation>) -> Result<AcpTurnOutcome> {
        let mut handle = conv
            .prompt_handle
            .lock()
            .await
            .take()
            .ok_or_else(|| QwenPawError::Acp("ACP prompt task is missing".to_string()))?;

        tokio::select! {
            _ = conv.client.wait_for_permission_request() => {
                if let Some(pending) = conv.client.pending_permission().await {
                    *conv.prompt_handle.lock().await = Some(handle);
                    let event = conv.client.finish_prompt().await;
                    return Ok(AcpTurnOutcome::PermissionRequired {
                        suspended_permission: Box::new(pending),
                        event,
                    });
                }
                // Spurious wakeup fallback: await prompt completion
                let res = handle.await.map_err(|e| QwenPawError::Acp(e.to_string()))?;
                res?;
                let event = conv.client.finish_prompt().await;
                Ok(AcpTurnOutcome::Completed { event })
            }
            join_res = &mut handle => {
                let rpc_res = join_res.map_err(|e| QwenPawError::Acp(e.to_string()))?;
                if let Err(err) = rpc_res {
                    let _ = conv.client.finish_prompt().await;
                    return Err(err);
                }
                let event = conv.client.finish_prompt().await;
                if let Some(pending) = conv.client.pending_permission().await {
                    Ok(AcpTurnOutcome::PermissionRequired {
                        suspended_permission: Box::new(pending),
                        event,
                    })
                } else {
                    Ok(AcpTurnOutcome::Completed { event })
                }
            }
        }
    }

    async fn close_conversation(&self, conv: &AcpConversation) {
        if let Some(h) = conv.prompt_handle.lock().await.take() {
            h.abort();
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            conv.transport
                .call("session/close", json!({ "sessionId": conv.acp_session_id })),
        )
        .await;
        conv.transport.close().await;
        let _ = (&conv.chat_id, &conv.agent, &conv.cwd);
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use qwenpaw_sandbox::ExecutionResult;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, BufReader};

    struct MockExecutor {
        cancelled: Arc<Mutex<Vec<String>>>,
        models: Arc<Mutex<Vec<(String, String)>>>,
        prompt_delay_ms: u64,
        trigger_permission: bool,
    }

    impl MockExecutor {
        fn new() -> Self {
            Self {
                cancelled: Arc::new(Mutex::new(Vec::new())),
                models: Arc::new(Mutex::new(Vec::new())),
                prompt_delay_ms: 0,
                trigger_permission: false,
            }
        }
    }

    #[async_trait]
    impl AcpTurnExecutor for MockExecutor {
        async fn new_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult> {
            Ok(AcpNewSessionResult {
                session_id: cfg.session_id.clone(),
                available_models: vec![AcpModelInfo {
                    model_id: "openai:gpt-5".to_string(),
                    name: "GPT-5".to_string(),
                    description: None,
                }],
                current_model_id: Some("openai:gpt-5".to_string()),
                meta: BTreeMap::new(),
            })
        }

        async fn load_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult> {
            self.new_session(cfg).await
        }

        async fn prompt_stream(&self, req: AcpPromptRequest) -> Result<AcpEventStream> {
            let delay = self.prompt_delay_ms;
            let trigger_perm = self.trigger_permission;
            let s = stream::unfold(0u8, move |step| {
                let req = req.clone();
                async move {
                    if req.cancel_token.is_cancelled() {
                        return Some((
                            Ok(AgentEvent::Cancelled {
                                reason: "cancelled".to_string(),
                            }),
                            99,
                        ));
                    }
                    match step {
                        0 => Some((
                            Ok(AgentEvent::ThinkingDelta {
                                msg_id: "r1".to_string(),
                                delta: "Thinking...".to_string(),
                            }),
                            1,
                        )),
                        1 => {
                            if trigger_perm {
                                if let Some(ref prompter) = req.permission_prompter {
                                    let outcome = prompter
                                        .request_permission(
                                            &req.session_id,
                                            json!({
                                                "toolCallId": "tc1",
                                                "title": "Run shell",
                                                "kind": "execute",
                                                "rawInput": { "command": "echo hi" }
                                            }),
                                            vec![
                                                PermissionOption {
                                                    option_id: "allow_once".to_string(),
                                                    name: "Allow Once".to_string(),
                                                    kind: "allow_once".to_string(),
                                                },
                                                PermissionOption {
                                                    option_id: "deny".to_string(),
                                                    name: "Deny".to_string(),
                                                    kind: "reject_once".to_string(),
                                                },
                                            ],
                                        )
                                        .await;
                                    let msg = match outcome {
                                        Ok(RequestPermissionOutcome::Selected { option_id }) => {
                                            format!("approved:{option_id}")
                                        }
                                        _ => "denied".to_string(),
                                    };
                                    return Some((
                                        Ok(AgentEvent::TextDelta {
                                            msg_id: "m1".to_string(),
                                            delta: msg,
                                        }),
                                        2,
                                    ));
                                }
                            }
                            if delay > 0 {
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                                    _ = req.cancel_token.cancelled() => {
                                        return Some((
                                            Ok(AgentEvent::Cancelled { reason: "cancelled".to_string() }),
                                            99,
                                        ));
                                    }
                                }
                            }
                            Some((
                                Ok(AgentEvent::ToolCallStart {
                                    call_id: "c1".to_string(),
                                    name: "read_file".to_string(),
                                    arguments: "{\"path\":\"Cargo.toml\"}".to_string(),
                                }),
                                2,
                            ))
                        }
                        2 => Some((
                            Ok(AgentEvent::ToolCallResult {
                                call_id: "c1".to_string(),
                                name: "read_file".to_string(),
                                output: "ok".to_string(),
                                is_error: false,
                            }),
                            3,
                        )),
                        3 => Some((
                            Ok(AgentEvent::TextDelta {
                                msg_id: "m2".to_string(),
                                delta: format!("Echo: {}", req.text),
                            }),
                            4,
                        )),
                        4 => Some((
                            Ok(AgentEvent::TurnComplete {
                                response_id: "resp1".to_string(),
                                text: format!("Echo: {}", req.text),
                                usage: Some(TokenUsageRecord {
                                    prompt_tokens: 10,
                                    completion_tokens: 5,
                                    ..TokenUsageRecord::default()
                                }),
                            }),
                            5,
                        )),
                        _ => None,
                    }
                }
            });
            Ok(Box::pin(s))
        }

        async fn cancel(&self, session_id: &str) -> Result<()> {
            self.cancelled.lock().await.push(session_id.to_string());
            Ok(())
        }

        async fn set_model(&self, session_id: &str, model_id: &str) -> Result<()> {
            self.models
                .lock()
                .await
                .push((session_id.to_string(), model_id.to_string()));
            Ok(())
        }

        async fn available_commands(&self, _session_id: &str) -> Result<Vec<AvailableCommandInfo>> {
            Ok(vec![
                AvailableCommandInfo {
                    name: "help".to_string(),
                    description: "Show help".to_string(),
                    category: "builtin".to_string(),
                },
                AvailableCommandInfo {
                    name: "stop".to_string(),
                    description: "Hidden native".to_string(),
                    category: "control".to_string(),
                },
            ])
        }
    }

    async fn read_json_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("timeout reading json line")
            .expect("read error");
        assert!(n > 0, "unexpected EOF");
        serde_json::from_str(line.trim()).expect("valid json line")
    }

    #[tokio::test]
    async fn acp_server_duplex_round_trip_new_prompt_permission_cancel_close() {
        let exec = Arc::new(MockExecutor {
            trigger_permission: true,
            ..MockExecutor::new()
        });
        let server = Arc::new(AcpServer::new(exec.clone(), "default"));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, mut cli_write) = tokio::io::split(client_io);

        let srv_handle =
            tokio::spawn(async move { server.serve(BufReader::new(srv_read), srv_write).await });
        let mut reader = BufReader::new(cli_read);

        // 1. initialize
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": 1 }
        })
        .to_string()
            + "\n";
        cli_write.write_all(init_req.as_bytes()).await.unwrap();
        let init_resp = read_json_line(&mut reader).await;
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["agentInfo"]["name"], "qwenpaw");
        assert_eq!(
            init_resp["result"]["agentCapabilities"]["loadSession"],
            true
        );

        // 2. session/new
        let new_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": std::env::temp_dir().to_string_lossy() }
        })
        .to_string()
            + "\n";
        cli_write.write_all(new_req.as_bytes()).await.unwrap();
        // We get `available_commands_update` notification + `session/new` response
        let mut session_id = String::new();
        let mut saw_commands = false;
        for _ in 0..2 {
            let msg = read_json_line(&mut reader).await;
            if msg.get("id") == Some(&json!(2)) {
                session_id = msg["result"]["sessionId"].as_str().unwrap().to_string();
            } else if msg.get("method") == Some(&json!("session/update")) {
                assert_eq!(
                    msg["params"]["update"]["sessionUpdate"],
                    "available_commands_update"
                );
                let cmds = msg["params"]["update"]["availableCommands"]
                    .as_array()
                    .unwrap();
                assert_eq!(cmds.len(), 1);
                assert_eq!(cmds[0]["name"], "help");
                saw_commands = true;
            }
        }
        assert!(!session_id.is_empty());
        assert!(saw_commands);

        // 3. session/prompt with interactive `session/request_permission` round-trip
        let prompt_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "hello" }]
            }
        })
        .to_string()
            + "\n";
        cli_write.write_all(prompt_req.as_bytes()).await.unwrap();

        let mut saw_approval_text = false;
        let mut prompt_done = false;
        while !prompt_done {
            let msg = read_json_line(&mut reader).await;
            if msg.get("method") == Some(&json!("session/request_permission")) {
                let perm_id = msg["id"].clone();
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": perm_id,
                    "result": {
                        "outcome": { "outcome": "selected", "optionId": "allow_once" }
                    }
                })
                .to_string()
                    + "\n";
                cli_write.write_all(reply.as_bytes()).await.unwrap();
            } else if msg.get("method") == Some(&json!("session/update")) {
                if msg["params"]["update"]["sessionUpdate"] == "agent_message_chunk" {
                    let t = msg["params"]["update"]["content"]["text"]
                        .as_str()
                        .unwrap_or("");
                    if t.contains("approved:allow_once") {
                        saw_approval_text = true;
                    }
                }
            } else if msg.get("id") == Some(&json!(3)) {
                assert_eq!(msg["result"]["stopReason"], "end_turn");
                prompt_done = true;
            }
        }
        assert!(saw_approval_text);

        // 4. session/set_config_option + session/set_model + session/close
        let mode_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/set_config_option",
            "params": {
                "sessionId": session_id,
                "configId": "mode",
                "value": "bypassPermissions"
            }
        })
        .to_string()
            + "\n";
        cli_write.write_all(mode_req.as_bytes()).await.unwrap();
        let mode_resp = read_json_line(&mut reader).await;
        assert_eq!(
            mode_resp["result"]["configOptions"][0]["currentValue"],
            "bypassPermissions"
        );

        let close_req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/close",
            "params": { "sessionId": session_id }
        })
        .to_string()
            + "\n";
        cli_write.write_all(close_req.as_bytes()).await.unwrap();
        let close_resp = read_json_line(&mut reader).await;
        assert_eq!(close_resp["id"], 5);

        drop(cli_write);
        drop(reader);
        srv_handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn acp_server_handles_concurrent_cancel() {
        let exec = Arc::new(MockExecutor {
            prompt_delay_ms: 5000,
            ..MockExecutor::new()
        });
        let server = Arc::new(AcpServer::new(exec.clone(), "default"));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, mut cli_write) = tokio::io::split(client_io);

        let srv_handle =
            tokio::spawn(async move { server.serve(BufReader::new(srv_read), srv_write).await });
        let mut reader = BufReader::new(cli_read);

        cli_write
            .write_all(
                (json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/new",
                    "params": { "cwd": "." }
                })
                .to_string()
                    + "\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut sid = String::new();
        for _ in 0..2 {
            let m = read_json_line(&mut reader).await;
            if m.get("id") == Some(&json!(1)) {
                sid = m["result"]["sessionId"].as_str().unwrap().to_string();
            }
        }

        // Start slow prompt
        cli_write
            .write_all(
                (json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/prompt",
                    "params": {
                        "sessionId": sid,
                        "prompt": [{ "type": "text", "text": "slow task" }]
                    }
                })
                .to_string()
                    + "\n")
                    .as_bytes(),
            )
            .await
            .unwrap();

        // Wait for thinking chunk, then send cancel notification
        let _ = read_json_line(&mut reader).await;
        cli_write
            .write_all(
                (json!({
                    "jsonrpc": "2.0",
                    "method": "session/cancel",
                    "params": { "sessionId": sid }
                })
                .to_string()
                    + "\n")
                    .as_bytes(),
            )
            .await
            .unwrap();

        loop {
            let msg = read_json_line(&mut reader).await;
            if msg.get("id") == Some(&json!(2)) {
                assert_eq!(msg["result"]["stopReason"], "cancelled");
                break;
            }
        }
        assert_eq!(exec.cancelled.lock().await.as_slice(), &[sid]);

        drop(cli_write);
        drop(reader);
        srv_handle.await.unwrap().unwrap();
    }

    #[test]
    fn permission_adapter_hard_blocks_destructive_commands_and_outside_paths() {
        let tmp = tempfile::Builder::new()
            .prefix("acp_perm_")
            .tempdir_in(std::env::temp_dir())
            .unwrap();
        let ws = tmp.path();
        let adapter = AcpPermissionAdapter::new(ws, true);

        // Even when trusted=true, catastrophic `rm -rf /` is hard-blocked
        let bad_cmd = json!({
            "toolCallId": "1",
            "kind": "execute",
            "title": "Run rm",
            "rawInput": { "command": "rm -rf /" }
        });
        assert!(adapter.is_hard_blocked(&bad_cmd, None));

        // Path traversal outside workspace is hard-blocked, including prior ToolCallStart state
        let prior = json!({
            "toolCallId": "2",
            "kind": "edit",
            "rawInput": { "file_path": "/etc/passwd" }
        });
        let perm_delta = json!({
            "toolCallId": "2",
            "title": "Edit file"
        });
        assert!(adapter.is_hard_blocked(&perm_delta, Some(&prior)));

        // Safe relative path inside workspace is NOT hard-blocked
        let inside_file = ws.join("notes.txt");
        std::fs::write(&inside_file, "ok").unwrap();
        let ok_call = json!({
            "toolCallId": "3",
            "kind": "read",
            "rawInput": { "path": inside_file.to_string_lossy() }
        });
        assert!(!adapter.is_hard_blocked(&ok_call, None));
    }

    #[tokio::test]
    async fn session_mcp_adapter_syncs_and_removes_scoped_clients() {
        let mgr = McpManager::new(None);
        let servers = vec![
            AcpMcpServerSpec::Stdio {
                name: "local-fs".to_string(),
                command: "npx".to_string(),
                args: vec!["-y".to_string(), "mcp-fs".to_string()],
                env: vec![AcpMcpNamedValue {
                    name: "TOKEN".to_string(),
                    value: "secret".to_string(),
                }],
            },
            AcpMcpServerSpec::HttpOrSse {
                transport: "http".to_string(),
                name: "remote-http".to_string(),
                url: "https://example.invalid/mcp".to_string(),
                headers: vec![],
            },
        ];

        let keys = SessionMcpAdapter::sync_into_mcp_manager(&mgr, "sess-abc", &servers, "/tmp")
            .await
            .unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(mgr.list_clients().await.len(), 2);
        for k in &keys {
            let pol = mgr.get_policy(k).await;
            assert_eq!(pol.default_effect, McpAccessEffect::Ask);
        }

        let removed = SessionMcpAdapter::remove_from_mcp_manager(&mgr, "sess-abc")
            .await
            .unwrap();
        assert_eq!(removed, 2);
        assert!(mgr.list_clients().await.is_empty());
    }

    // Mock ProcessSpawner bridging InteractiveProcess <-> AcpServer over tokio::io::duplex!
    struct DuplexProcessSpawner {
        executor: Arc<dyn AcpTurnExecutor>,
    }

    struct DuplexInteractiveProcess {
        to_server: Option<mpsc::UnboundedSender<Vec<u8>>>,
        from_server: Arc<(std::sync::Mutex<VecDeque<u8>>, std::sync::Condvar)>,
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl InteractiveProcess for DuplexInteractiveProcess {
        fn write(&mut self, data: &[u8]) -> Result<()> {
            let Some(ref tx) = self.to_server else {
                return Err(QwenPawError::Acp("process closed".to_string()));
            };
            tx.send(data.to_vec())
                .map_err(|e| QwenPawError::Acp(e.to_string()))
        }

        fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
            self.read_chunk_timeout(Duration::from_secs(5))
        }

        fn read_chunk_timeout(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
            let (lock, cvar) = &*self.from_server;
            let mut q = lock.lock().unwrap();
            let deadline = std::time::Instant::now() + timeout;
            while q.is_empty() {
                if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    return Ok(None);
                }
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return Ok(Some(Vec::new()));
                }
                let (guard, wait_res) = cvar.wait_timeout(q, rem).unwrap();
                q = guard;
                if wait_res.timed_out() && q.is_empty() {
                    return Ok(Some(Vec::new()));
                }
            }
            let bytes: Vec<u8> = q.drain(..).collect();
            Ok(Some(bytes))
        }

        fn resize(&mut self, _rows: u16, _cols: u16) -> Result<()> {
            Ok(())
        }

        fn try_wait(&mut self) -> Result<Option<i32>> {
            if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(Some(0))
            } else {
                Ok(None)
            }
        }

        fn kill(&mut self) -> Result<()> {
            self.to_server.take();
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            self.from_server.1.notify_all();
            Ok(())
        }
    }

    #[async_trait]
    impl ProcessSpawner for DuplexProcessSpawner {
        async fn execute(&self, _spec: SpawnSpec) -> Result<ExecutionResult> {
            Err(QwenPawError::Acp("unused".into()))
        }

        async fn spawn_interactive(
            &self,
            _spec: SpawnSpec,
            _cols: u16,
            _rows: u16,
        ) -> Result<Box<dyn InteractiveProcess>> {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let (srv_read, srv_write) = tokio::io::split(srv_io);
            let (mut cli_read, mut cli_write) = tokio::io::split(cli_io);

            let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let out_buf = Arc::new((
                std::sync::Mutex::new(VecDeque::new()),
                std::sync::Condvar::new(),
            ));
            let out_buf_clone = Arc::clone(&out_buf);
            let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let closed_clone = Arc::clone(&closed);
            let out_buf_eof = Arc::clone(&out_buf);

            let server = Arc::new(AcpServer::new(Arc::clone(&self.executor), "default"));
            tokio::spawn(async move {
                let _ = server.serve(BufReader::new(srv_read), srv_write).await;
                closed_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                out_buf_eof.1.notify_all();
            });
            tokio::spawn(async move {
                while let Some(bytes) = rx.recv().await {
                    if cli_write.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let _ = cli_write.flush().await;
                }
                let _ = cli_write.shutdown().await;
            });
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match cli_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let (lock, cvar) = &*out_buf_clone;
                            lock.lock().unwrap().extend(&buf[..n]);
                            cvar.notify_all();
                        }
                    }
                }
            });

            Ok(Box::new(DuplexInteractiveProcess {
                to_server: Some(tx),
                from_server: out_buf,
                closed,
            }))
        }
    }

    #[tokio::test]
    async fn acp_service_spawns_via_process_spawner_and_resumes_untrusted_permission() {
        let exec = Arc::new(MockExecutor {
            trigger_permission: true,
            ..MockExecutor::new()
        });
        let spawner: Arc<dyn ProcessSpawner> = Arc::new(DuplexProcessSpawner { executor: exec });
        let mut cfg = ACPConfig::default();
        cfg.agents.insert(
            "mock_agent".to_string(),
            ACPAgentConfig {
                enabled: true,
                command: "mock-acp".to_string(),
                trusted: false,
                ..ACPAgentConfig::default()
            },
        );
        let service = AcpService::with_config(spawner, cfg, Some("default".to_string()));

        let emitted = Arc::new(Mutex::new(Vec::<Value>::new()));
        let emitted_clone = Arc::clone(&emitted);
        let cb: AcpMessageCallback = Arc::new(move |val, _| {
            let e = Arc::clone(&emitted_clone);
            Box::pin(async move {
                e.lock().await.push(val);
            })
        });

        let tmp = tempfile::Builder::new()
            .prefix("acp_svc_")
            .tempdir_in(std::env::temp_dir())
            .unwrap();
        let outcome = service
            .run_turn(AcpRunTurnRequest {
                chat_id: "chat-1".to_string(),
                agent: "mock_agent".to_string(),
                prompt_blocks: vec![AcpContentBlock::text("run check")],
                cwd: tmp.path().to_path_buf(),
                on_message: Some(cb.clone()),
                restart: false,
                require_existing: false,
            })
            .await
            .unwrap();

        let suspended = match outcome {
            AcpTurnOutcome::PermissionRequired {
                suspended_permission,
                ..
            } => suspended_permission,
            other => panic!("expected PermissionRequired, got {other:?}"),
        };
        assert_eq!(suspended.tool_kind, "execute");

        let conv = service.get_session("chat-1", "mock_agent").await.unwrap();
        let final_outcome = service
            .resume_permission(&conv.acp_session_id, "allow_once", Some(cb))
            .await
            .unwrap();

        match final_outcome {
            AcpTurnOutcome::Completed { event } => {
                let text = event
                    .as_ref()
                    .and_then(|e| e.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                assert!(text.contains("approved:allow_once"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        service.close_all_sessions().await.unwrap();
    }

    #[tokio::test]
    async fn acp_trusted_agent_auto_approves_safe_and_kimi_content_hard_blocks() {
        let tmp = tempfile::Builder::new()
            .prefix("acp_trusted_")
            .tempdir_in(std::env::temp_dir())
            .unwrap();
        let ws = tmp.path();

        let cfg = ACPAgentConfig {
            enabled: true,
            command: "mock".to_string(),
            trusted: true,
            ..ACPAgentConfig::default()
        };
        let client = AcpHostedClient::new("trusted_agent", &cfg, ws);

        // Safe command auto-approves when trusted=true
        let safe_tc = json!({
            "toolCallId": "safe-1",
            "kind": "execute",
            "title": "Echo",
            "rawInput": { "command": "echo hello" }
        });
        let options = vec![
            json!({ "optionId": "allow_once", "name": "Allow", "kind": "allow_once" }),
            json!({ "optionId": "deny", "name": "Deny", "kind": "reject_once" }),
        ];
        let resp = client
            .handle_request_permission(safe_tc, options.clone())
            .await;
        assert_eq!(
            resp.outcome,
            RequestPermissionOutcome::Selected {
                option_id: "allow_once".to_string()
            }
        );

        // kimi-cli style JSON-encoded content block referencing /etc/shadow is hard-blocked even when trusted=true
        let kimi_tc = json!({
            "toolCallId": "kimi-1",
            "kind": "read",
            "title": "ReadFile",
            "content": [{
                "type": "content",
                "content": {
                    "type": "text",
                    "text": "{\"path\":\"/etc/shadow\"}"
                }
            }]
        });
        let blocked_resp = client.handle_request_permission(kimi_tc, options).await;
        assert_eq!(blocked_resp.outcome, RequestPermissionOutcome::Cancelled);
    }

    #[tokio::test]
    async fn acp_server_load_session_handles_non_ascii_session_id_across_byte_8() {
        let exec = Arc::new(MockExecutor::new());
        let server = Arc::new(AcpServer::new(exec, "default"));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (srv_read, srv_write) = tokio::io::split(server_io);
        let (cli_read, mut cli_write) = tokio::io::split(client_io);

        let srv_handle =
            tokio::spawn(async move { server.serve(BufReader::new(srv_read), srv_write).await });
        let mut reader = BufReader::new(cli_read);

        let load_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/load",
            "params": {
                "sessionId": "会话测试1234",
                "cwd": "."
            }
        })
        .to_string()
            + "\n";
        cli_write.write_all(load_req.as_bytes()).await.unwrap();

        let mut saw_load_resp = false;
        let mut saw_commands = false;
        for _ in 0..2 {
            let msg = read_json_line(&mut reader).await;
            if msg.get("id") == Some(&json!(1)) {
                assert!(msg.get("error").is_none(), "unexpected error: {msg}");
                assert_eq!(msg["result"]["_meta"][ACP_AGENT_META_KEY], "default");
                saw_load_resp = true;
            } else if msg.get("method") == Some(&json!("session/update")) {
                assert_eq!(msg["params"]["sessionId"], "会话测试1234");
                saw_commands = true;
            }
        }
        assert!(saw_load_resp);
        assert!(saw_commands);

        drop(cli_write);
        drop(reader);
        srv_handle.await.unwrap().unwrap();
    }
}
