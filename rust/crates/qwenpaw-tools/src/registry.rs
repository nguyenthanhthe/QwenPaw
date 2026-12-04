//! Core `Tool` trait, `AgentToolBridge`, `ToolContext`, `ToolOutput`, and `Toolkit`
//! execution coordinator with `ToolGuardEngine` pre-checks, timeouts, and output offloading.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use qwenpaw_browser::{BrowserService, DesktopScreenshotter};
use qwenpaw_config::{ConfigStore, ToolsConfig};
use qwenpaw_memory::MemoryStore;
use qwenpaw_sandbox::{PortablePtySpawner, ProcessSpawner};
use qwenpaw_security::{format_findings_summary, ToolGuardEngine};
use qwenpaw_storage::{io::write_bytes_atomic, TokenUsageManager};
use qwenpaw_types::{ContentBlock, QwenPawError, Result, TextContent, TRUNCATION_NOTICE_MARKER};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::builtins::register_all_builtins;
use crate::tool_calls::ToolCallTracker;

const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;
const DEFAULT_TOOL_TIMEOUT_SECS: f64 = 120.0;

/// Tool descriptor + JSON Schema definition exposed to LLM providers and `/api/tools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
    #[serde(default = "default_true")]
    pub enabled_by_default: bool,
    #[serde(default = "default_internal")]
    pub tool_type: String,
    #[serde(default)]
    pub requires_sandbox: Vec<String>,
    #[serde(default)]
    pub target_param: Option<String>,
    #[serde(default)]
    pub policy_name: Option<String>,
    #[serde(default = "default_true")]
    pub display_to_user: bool,
    #[serde(default)]
    pub async_execution: bool,
    #[serde(default)]
    pub icon: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_internal() -> String {
    "internal".to_string()
}

/// External DTO matching `ToolInfo` returned by `GET /api/tools`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub enabled: bool,
    pub description: String,
    pub display_to_user: bool,
    pub async_execution: bool,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub config: BTreeMap<String, Value>,
}

/// Structured output returned by any [`Tool::call`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: Vec<ContentBlock>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl ToolOutput {
    /// Construct a successful text tool output.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::Text(TextContent::new(text))],
            is_error: false,
            metadata: BTreeMap::new(),
        }
    }

    /// Construct an error text tool output.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::Text(TextContent::new(message))],
            is_error: true,
            metadata: BTreeMap::new(),
        }
    }

    /// Construct a successful JSON-formatted tool output.
    pub fn json(value: &Value) -> Self {
        let rendered = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
        Self::text(rendered)
    }

    /// Concatenate all text content blocks for logging, truncation, or assertions.
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        for block in &self.content {
            if let ContentBlock::Text(t) = block {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&t.text);
            }
        }
        out
    }
}

/// Callback bridge decoupling multi-agent tools in `qwenpaw-tools` from `qwenpaw-agent`.
#[async_trait]
pub trait AgentToolBridge: Send + Sync {
    async fn list_agents(&self) -> Result<Value>;

    async fn chat_with_agent(
        &self,
        to_agent: &str,
        text: &str,
        session_id: Option<&str>,
        timeout_secs: u64,
    ) -> Result<Value>;

    async fn submit_to_agent(
        &self,
        to_agent: &str,
        text: &str,
        session_id: Option<&str>,
        timeout_secs: Option<f64>,
    ) -> Result<Value>;

    async fn check_agent_task(&self, task_id: &str) -> Result<Value>;

    async fn spawn_subagent(&self, params: Value) -> Result<Value>;

    async fn delegate_external_agent(&self, params: Value) -> Result<Value> {
        let _ = params;
        Err(QwenPawError::Acp(
            "external agent delegation bridge is not configured".to_string(),
        ))
    }
}

/// Execution context passed to every tool invocation.
#[derive(Clone)]
pub struct ToolContext {
    pub agent_id: String,
    pub session_id: String,
    pub workspace_dir: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub working_dir: PathBuf,
    pub spawner: Arc<dyn ProcessSpawner>,
    pub browser: Option<Arc<dyn BrowserService>>,
    pub screenshotter: Arc<DesktopScreenshotter>,
    pub memory: Option<Arc<dyn MemoryStore>>,
    pub guard: Arc<ToolGuardEngine>,
    pub config_store: Option<Arc<ConfigStore>>,
    pub token_usage: Option<Arc<TokenUsageManager>>,
    pub tool_calls: Option<Arc<ToolCallTracker>>,
    pub agent_bridge: Option<Arc<dyn AgentToolBridge>>,
    pub toolkit: Option<Arc<Toolkit>>,
    pub http_client: reqwest::Client,
    pub tool_configs: BTreeMap<String, BTreeMap<String, Value>>,
    pub max_output_bytes: usize,
    pub default_timeout_secs: f64,
    pub f1_exploration_mode: Arc<AtomicBool>,
}

impl ToolContext {
    /// Construct a ready-to-use `ToolContext` rooted at `workspace_dir` with default
    /// `PortablePtySpawner`, `ToolGuardEngine`, `DesktopScreenshotter`, and `reqwest::Client`.
    pub fn new(
        agent_id: impl Into<String>,
        session_id: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
    ) -> Self {
        let ws = workspace_dir.into();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("Mozilla/5.0 (compatible; QwenPaw/2.3)")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            agent_id: agent_id.into(),
            session_id: session_id.into(),
            working_dir: ws.clone(),
            workspace_dir: ws,
            project_dir: None,
            spawner: Arc::new(PortablePtySpawner::new()),
            browser: None,
            screenshotter: Arc::new(DesktopScreenshotter::new()),
            memory: None,
            guard: Arc::new(ToolGuardEngine::new()),
            config_store: None,
            token_usage: None,
            tool_calls: None,
            agent_bridge: None,
            toolkit: None,
            http_client,
            tool_configs: BTreeMap::new(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            default_timeout_secs: DEFAULT_TOOL_TIMEOUT_SECS,
            f1_exploration_mode: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Resolve a user-supplied file path relative to `project_dir` (if set) or `workspace_dir`.
    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        let trimmed = raw.trim();
        let home = std::env::var("HOME").ok();
        let userprofile = std::env::var("USERPROFILE").ok();
        let expanded = expand_tilde_with(trimmed, home.as_deref(), userprofile.as_deref());
        if expanded.is_absolute() {
            expanded
        } else {
            self.project_dir
                .as_ref()
                .unwrap_or(&self.workspace_dir)
                .join(expanded)
        }
    }
}

fn expand_tilde_with(raw: &str, home: Option<&str>, userprofile: Option<&str>) -> PathBuf {
    let resolved_home = home
        .filter(|v| !v.is_empty())
        .or_else(|| userprofile.filter(|v| !v.is_empty()));
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(h) = resolved_home {
            return PathBuf::from(h).join(rest);
        }
    } else if raw == "~" {
        if let Some(h) = resolved_home {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(raw)
}

/// Trait implemented by every built-in, memory, or MCP tool.
#[async_trait]
pub trait Tool: Send + Sync {
    fn definition(&self) -> ToolDefinition;

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput>;
}

/// Thread-safe registry and execution engine for built-in and dynamic (MCP/plugin) tools.
#[derive(Default)]
pub struct Toolkit {
    tools: RwLock<BTreeMap<String, Arc<dyn Tool>>>,
    disabled: RwLock<HashSet<String>>,
    async_overrides: RwLock<BTreeMap<String, bool>>,
}

impl std::fmt::Debug for Toolkit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Toolkit").finish()
    }
}

impl Toolkit {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a [`Toolkit`] pre-populated with all 26 QwenPaw built-in tools.
    pub fn with_builtins() -> Self {
        let mut tk = Self::new();
        tk.register_builtins();
        tk
    }

    /// Register all 26 built-in QwenPaw tools.
    pub fn register_builtins(&mut self) {
        register_all_builtins(self);
    }

    /// Register (or replace) a tool dynamically — used by built-ins, memory tools, and MCP adapters.
    pub fn register(&self, tool: Arc<dyn Tool>) {
        let def = tool.definition();
        let name = def.name.clone();
        if let Ok(mut map) = self.tools.write() {
            map.insert(name.clone(), tool);
        }
        if !def.enabled_by_default {
            if let Ok(mut dis) = self.disabled.write() {
                dis.insert(name);
            }
        }
    }

    /// Remove a tool by name. Returns `true` if it was registered.
    pub fn unregister(&self, name: &str) -> bool {
        self.tools
            .write()
            .ok()
            .and_then(|mut map| map.remove(name))
            .is_some()
    }

    /// Look up a registered tool by name.
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.read().ok()?.get(name).cloned()
    }

    /// Enable or disable a registered tool.
    pub fn set_enabled(&self, name: &str, enabled: bool) {
        if let Ok(mut dis) = self.disabled.write() {
            if enabled {
                dis.remove(name);
            } else {
                dis.insert(name.to_string());
            }
        }
    }

    /// Check whether a tool is currently enabled.
    pub fn is_enabled(&self, name: &str) -> bool {
        self.disabled
            .read()
            .map(|dis| !dis.contains(name))
            .unwrap_or(true)
    }

    /// Override `async_execution` flag for a tool (`/api/tools/{tool_name}/async-execution`).
    pub fn set_async_execution(&self, name: &str, async_exec: bool) {
        if let Ok(mut ov) = self.async_overrides.write() {
            ov.insert(name.to_string(), async_exec);
        }
    }

    /// Return sorted names of all registered tools.
    pub fn names(&self) -> Vec<String> {
        self.tools
            .read()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Return [`ToolDefinition`]s, optionally filtered to enabled tools or an explicit allowlist.
    pub fn definitions(
        &self,
        only_enabled: bool,
        allowlist: Option<&HashSet<String>>,
    ) -> Vec<ToolDefinition> {
        let Ok(map) = self.tools.read() else {
            return Vec::new();
        };
        map.values()
            .map(|t| t.definition())
            .filter(|def| !only_enabled || self.is_enabled(&def.name))
            .filter(|def| allowlist.is_none_or(|a| a.contains(&def.name)))
            .collect()
    }

    /// Build `/api/tools` response list merging registered definitions with persisted `ToolsConfig`.
    pub fn list_info(&self, cfg: &ToolsConfig) -> Vec<ToolInfo> {
        let Ok(map) = self.tools.read() else {
            return Vec::new();
        };
        let async_ov = self.async_overrides.read().ok();
        map.values()
            .map(|tool| {
                let def = tool.definition();
                let persisted = cfg.builtin_tools.get(&def.name);
                let enabled = persisted
                    .map(|p| p.enabled)
                    .unwrap_or_else(|| self.is_enabled(&def.name));
                let async_execution = async_ov
                    .as_ref()
                    .and_then(|m| m.get(&def.name).copied())
                    .or_else(|| persisted.map(|p| p.async_execution))
                    .unwrap_or(def.async_execution);
                ToolInfo {
                    name: def.name.clone(),
                    enabled,
                    description: persisted
                        .filter(|p| !p.description.is_empty())
                        .map(|p| p.description.clone())
                        .unwrap_or(def.description),
                    display_to_user: persisted
                        .map(|p| p.display_to_user)
                        .unwrap_or(def.display_to_user),
                    async_execution,
                    icon: persisted.and_then(|p| p.icon.clone()).or(def.icon),
                    config: persisted.map(|p| p.config.clone()).unwrap_or_default(),
                }
            })
            .collect()
    }

    /// Execute `name` with `ToolGuardEngine` pre-check, `ToolCallTracker` instrumentation,
    /// timeout enforcement, and oversized-output snapshot offloading.
    pub async fn execute(&self, ctx: &ToolContext, name: &str, args: Value) -> Result<ToolOutput> {
        let tool = self
            .get(name)
            .ok_or_else(|| QwenPawError::NotFound(format!("tool '{name}' is not registered")))?;

        if !self.is_enabled(name) {
            return Err(QwenPawError::SandboxViolation(format!(
                "tool '{name}' is disabled"
            )));
        }

        // 1. Pre-execution security guard check (`ToolGuardEngine`).
        if ctx.guard.is_denied(name) {
            return Err(QwenPawError::SandboxViolation(format!(
                "tool '{name}' is denied by tool guard policy"
            )));
        }
        let params_map = json_args_to_btree(&args);
        let only_always_run = !ctx.guard.is_guarded(name);
        if let Some(guard_res) = ctx.guard.guard(name, &params_map, only_always_run) {
            if ctx.guard.should_auto_deny_result(Some(&guard_res)) || !guard_res.is_safe() {
                let summary = format_findings_summary(&guard_res, 5);
                return Err(QwenPawError::SandboxViolation(format!(
                    "tool guard blocked '{name}': {summary}"
                )));
            }
        }

        // 2. Register in ToolCallTracker if attached.
        let call_id = Uuid::new_v4().to_string();
        let timeout_secs = args
            .get("timeout")
            .and_then(Value::as_f64)
            .filter(|t| *t > 0.0)
            .unwrap_or(ctx.default_timeout_secs);
        if let Some(tracker) = &ctx.tool_calls {
            let _ = tracker.start(&ctx.session_id, &call_id, name, Some(timeout_secs));
        }

        // 3. Execute with timeout.
        let exec_res = tokio::time::timeout(
            Duration::from_secs_f64(timeout_secs.max(0.1)),
            tool.call(ctx, args),
        )
        .await;

        let mut output = match exec_res {
            Ok(Ok(out)) => out,
            Ok(Err(err)) => {
                if let Some(tracker) = &ctx.tool_calls {
                    let _ = tracker.finish(&ctx.session_id, &call_id, true, Some(&err.to_string()));
                }
                return Err(err);
            }
            Err(_) => {
                let msg = format!("tool '{name}' timed out after {timeout_secs:.1}s");
                if let Some(tracker) = &ctx.tool_calls {
                    let _ = tracker.finish(&ctx.session_id, &call_id, true, Some(&msg));
                }
                return Err(QwenPawError::CommandExecution(msg));
            }
        };

        // 4. Truncate / offload oversized text outputs beyond `ctx.max_output_bytes`.
        let full_text = output.text_content();
        if ctx.max_output_bytes > 0 && full_text.len() > ctx.max_output_bytes {
            let offload_dir = ctx.workspace_dir.join("tool_results");
            let offload_path = offload_dir.join(format!("{name}_{call_id}.txt"));
            let saved_path = write_bytes_atomic(&offload_path, full_text.as_bytes())
                .ok()
                .map(|()| offload_path);
            let mut cutoff = ctx.max_output_bytes;
            while cutoff > 0 && !full_text.is_char_boundary(cutoff) {
                cutoff -= 1;
            }
            let prefix = &full_text[..cutoff];
            let notice = match &saved_path {
                Some(p) => format!(
                    "{prefix}\n{TRUNCATION_NOTICE_MARKER}\nFull output ({} bytes) saved to: {}",
                    full_text.len(),
                    p.display()
                ),
                None => format!(
                    "{prefix}\n{TRUNCATION_NOTICE_MARKER}\nOutput truncated from {} bytes.",
                    full_text.len()
                ),
            };
            output.content = vec![ContentBlock::Text(TextContent::new(notice))];
            if let Some(p) = &saved_path {
                output.metadata.insert(
                    "offload_path".to_string(),
                    json!(p.to_string_lossy().to_string()),
                );
            }
            if let Some(tracker) = &ctx.tool_calls {
                let _ = tracker.offload(&ctx.session_id, &call_id, saved_path);
            }
        }

        if let Some(tracker) = &ctx.tool_calls {
            let text_now = output.text_content();
            let _ = tracker.finish(&ctx.session_id, &call_id, output.is_error, Some(&text_now));
        }

        Ok(output)
    }
}

fn json_args_to_btree(args: &Value) -> BTreeMap<String, Value> {
    match args {
        Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::expand_tilde_with;
    use std::path::PathBuf;

    #[test]
    fn expand_tilde_supports_home_userprofile_and_backslashes() {
        assert_eq!(
            expand_tilde_with("~/notes/a.md", Some("/home/alice"), None),
            PathBuf::from("/home/alice").join("notes/a.md")
        );
        assert_eq!(
            expand_tilde_with(r"~\notes\a.md", None, Some(r"C:\Users\Alice")),
            PathBuf::from(r"C:\Users\Alice").join(r"notes\a.md")
        );
        assert_eq!(
            expand_tilde_with("~/notes", Some(""), Some(r"C:\Users\Alice")),
            PathBuf::from(r"C:\Users\Alice").join("notes")
        );
        assert_eq!(
            expand_tilde_with("~", None, Some(r"C:\Users\Alice")),
            PathBuf::from(r"C:\Users\Alice")
        );
    }
}
