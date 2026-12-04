//! Shared agent DTOs, streaming events, and cross-module traits/handles.
//!
//! Field ordering on HTTP-facing DTOs matches upstream Python FastAPI/Pydantic
//! responses (`rust/app-cases/http/*.body`) byte-for-byte when serialized via
//! `serde_json`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use qwenpaw_config::{AdvisorInterventionConfig, AgentProfileConfig, ModelSlotConfig};
use qwenpaw_memory::MemoryStore;
use qwenpaw_providers::{ModelInfo, ModelThinkingControl, ThinkingControl};
use qwenpaw_types::{Event, Message, Result, TokenUsageRecord};
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ---------------------------------------------------------------------------
// Agent & Workspace HTTP DTOs (exact field order preserved for serde_json)
// ---------------------------------------------------------------------------

/// Runtime startup state for one configured agent (`src/qwenpaw/app/agent_startup.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStartupStatus {
    Disabled,
    #[default]
    Pending,
    Starting,
    Running,
    Failed,
}

impl AgentStartupStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Pending => "pending",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for AgentStartupStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Summary of one configured agent (`GET /api/agents`, `32-agents-list`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub workspace_dir: String,
    pub enabled: bool,
    pub pinned: bool,
    pub startup_status: AgentStartupStatus,
    #[serde(default = "default_qwenpaw_backend")]
    pub backend: String,
    #[serde(default)]
    pub backend_capabilities: BTreeMap<String, Value>,
    #[serde(default = "default_available_status")]
    pub backend_status: String,
    #[serde(default)]
    pub backend_plugin_id: Option<String>,
    #[serde(default)]
    pub backend_model: Option<String>,
    #[serde(default)]
    pub backend_reasoning_effort: Option<String>,
    #[serde(default)]
    pub active_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub managed_by_app: Option<String>,
    #[serde(default = "default_true")]
    pub available_in_chat: bool,
}

fn default_qwenpaw_backend() -> String {
    "qwenpaw".to_string()
}

fn default_available_status() -> String {
    "available".to_string()
}

fn default_true() -> bool {
    true
}

/// Response wrapper for `GET /api/agents`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentListResponse {
    pub agents: Vec<AgentSummary>,
}

/// Backend descriptor entry returned in `GET /api/agents/backends` (`33-agents-backends`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendCatalogEntry {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub plugin_id: Option<String>,
    #[serde(default = "default_available_status")]
    pub status: String,
    #[serde(default)]
    pub capabilities: BTreeMap<String, Value>,
    #[serde(default)]
    pub config_fields: Vec<Value>,
}

/// Response wrapper for `GET /api/agents/backends`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BackendCatalogResponse {
    pub backends: Vec<BackendCatalogEntry>,
}

/// Live agent task status (`GET /api/agents/{id}/agent-status`, `35-agent-default-status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRuntimeStatus {
    pub status: String,
    pub running_task_count: usize,
    #[serde(default)]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_finish_at: Option<DateTime<Utc>>,
}

impl Default for AgentRuntimeStatus {
    fn default() -> Self {
        Self::idle(None, None)
    }
}

impl AgentRuntimeStatus {
    pub fn idle(last_run_at: Option<DateTime<Utc>>, last_finish_at: Option<DateTime<Utc>>) -> Self {
        Self {
            status: "idle".to_string(),
            running_task_count: 0,
            last_run_at,
            last_finish_at,
        }
    }

    pub fn running(
        running_task_count: usize,
        last_run_at: Option<DateTime<Utc>>,
        last_finish_at: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            status: "running".to_string(),
            running_task_count,
            last_run_at,
            last_finish_at,
        }
    }

    pub fn disabled() -> Self {
        Self {
            status: "disabled".to_string(),
            running_task_count: 0,
            last_run_at: None,
            last_finish_at: None,
        }
    }
}

/// Resolved thinking capability & preference view (`GET /api/chats/thinking-default`, `39`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingView {
    pub decision_model_configured: bool,
    pub model_source: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub model_name: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub model_key: String,
    #[serde(default)]
    pub effective_max_input_length: Option<u32>,
    #[serde(default)]
    pub control: ModelThinkingControl,
    #[serde(default)]
    pub value: ThinkingControl,
    #[serde(default)]
    pub effective: ThinkingControl,
    pub source: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Selectable loop mode descriptor (`GET /api/loops`, `61-loops-list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopModeInfo {
    pub id: String,
    pub name: String,
    pub slash_command: String,
    pub description: String,
    pub source: String,
    #[serde(default)]
    pub name_i18n: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub description_i18n: Option<BTreeMap<String, String>>,
}

/// Active loop status for a session (`GET /api/loops/status`, `62-loops-status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopModeStatus {
    pub state: String,
    #[serde(default)]
    pub mode: Option<LoopModeInfo>,
}

impl Default for LoopModeStatus {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            mode: None,
        }
    }
}

/// Built-in stop-gate catalog entry (`GET /api/loops/gates/catalog`, `63-loops-gates-catalog`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateCatalogEntry {
    #[serde(rename = "type")]
    pub gate_type: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub schema: Value,
    pub cost: String,
    #[serde(default)]
    pub exclusive_group: Option<String>,
}

/// Coding mode state (`GET /api/coding-mode`, `64-coding-mode-get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingModeState {
    pub enabled: bool,
    pub agent_id: String,
}

/// Mid-run advisor intervention thresholds (`GET /api/advisor-mode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisorInterventionState {
    pub consecutive_failures: u32,
    pub window_size: u32,
    pub window_failures: u32,
    pub cooldown_steps: u32,
    pub max_interventions: u32,
}

impl Default for AdvisorInterventionState {
    fn default() -> Self {
        Self::from(AdvisorInterventionConfig::default())
    }
}

impl From<AdvisorInterventionConfig> for AdvisorInterventionState {
    fn from(cfg: AdvisorInterventionConfig) -> Self {
        Self {
            consecutive_failures: cfg.consecutive_failures,
            window_size: cfg.window_size,
            window_failures: cfg.window_failures,
            cooldown_steps: cfg.cooldown_steps,
            max_interventions: cfg.max_interventions,
        }
    }
}

impl From<&AdvisorInterventionConfig> for AdvisorInterventionState {
    fn from(cfg: &AdvisorInterventionConfig) -> Self {
        Self {
            consecutive_failures: cfg.consecutive_failures,
            window_size: cfg.window_size,
            window_failures: cfg.window_failures,
            cooldown_steps: cfg.cooldown_steps,
            max_interventions: cfg.max_interventions,
        }
    }
}

/// Complete Advisor Mode state (`GET /api/advisor-mode`, `65-advisor-mode-get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisorModeState {
    pub enabled: bool,
    pub plan_enabled: bool,
    pub followup_enabled: bool,
    pub on_demand_enabled: bool,
    pub max_consults: u32,
    pub recent_messages: u32,
    pub intervention: AdvisorInterventionState,
    pub agent_id: String,
    #[serde(default)]
    pub advisor_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub worker_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub advisor_model_override: Option<ModelSlotConfig>,
    #[serde(default)]
    pub worker_model_override: Option<ModelSlotConfig>,
    pub advisor_thinking: String,
    #[serde(default)]
    pub main_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub subagent_model: Option<ModelSlotConfig>,
}

/// Slash command entry (`GET /api/workspace/commands/available`, `55`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableCommandInfo {
    pub name: String,
    pub description: String,
    pub category: String,
}

/// Response wrapper for `GET /api/workspace/commands/available`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableCommandsResponse {
    pub commands: Vec<AvailableCommandInfo>,
}

// ---------------------------------------------------------------------------
// Slot conversion helpers (`qwenpaw-config` <-> `qwenpaw-providers`)
// ---------------------------------------------------------------------------

pub fn config_slot_to_provider(slot: &ModelSlotConfig) -> qwenpaw_providers::ModelSlotConfig {
    qwenpaw_providers::ModelSlotConfig {
        provider_id: slot.provider_id.clone(),
        model: slot.model.clone(),
    }
}

pub fn provider_slot_to_config(slot: &qwenpaw_providers::ModelSlotConfig) -> ModelSlotConfig {
    ModelSlotConfig {
        provider_id: slot.provider_id.clone(),
        model: slot.model.clone(),
    }
}

/// Construct a [`ModelThinkingControl`] matching Pydantic's defaults
/// (`kind: "unknown"`, `wire: "native"`).
pub fn default_model_thinking_control() -> ModelThinkingControl {
    ModelThinkingControl {
        kind: "unknown".to_string(),
        wire: "native".to_string(),
        ..ModelThinkingControl::default()
    }
}

// ---------------------------------------------------------------------------
// Agent streaming event enum
// ---------------------------------------------------------------------------

/// High-level streaming event produced during an agent turn or bridged to SSE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEvent {
    ThinkingDelta {
        msg_id: String,
        delta: String,
    },
    TextDelta {
        msg_id: String,
        delta: String,
    },
    ToolCallStart {
        call_id: String,
        name: String,
        arguments: String,
    },
    ToolCallDelta {
        index: usize,
        call_id: Option<String>,
        name: Option<String>,
        arguments_delta: String,
    },
    ToolCallResult {
        call_id: String,
        name: String,
        output: String,
        is_error: bool,
    },
    TurnComplete {
        response_id: String,
        text: String,
        usage: Option<TokenUsageRecord>,
    },
    Compacted {
        original_tokens: usize,
        compacted_tokens: usize,
        summary: Option<String>,
    },
    GateTriggered {
        gate_name: String,
        action: StopAction,
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
    Cancelled {
        reason: String,
    },
    EnvelopeEvent(Event),
}

// ---------------------------------------------------------------------------
// Prompt assembly shared context
// ---------------------------------------------------------------------------

/// A preloaded skill rendered directly into the system prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloadedSkill {
    pub name: String,
    pub description: String,
    pub dir: PathBuf,
    pub markdown: String,
}

/// Summary metadata for a non-preloaded skill discoverable via Skill Viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerSkillSummary {
    pub name: String,
    pub description: String,
    pub dir: PathBuf,
}

/// A configured project directory shown by `DirectoryContextContributor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDirEntry {
    pub path: PathBuf,
    pub label: Option<String>,
    pub exists: bool,
}

/// Context passed into [`crate::prompt::PromptContributor`] and [`crate::prompt::AgentPromptBuilder`].
#[derive(Clone, Default)]
pub struct PromptContext {
    pub workspace_dir: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub project_dirs: Vec<ProjectDirEntry>,
    pub project_dir_from_workspace_fallback: bool,
    pub agent_id: String,
    pub session_id: String,
    pub language: String,
    pub heartbeat_enabled: bool,
    pub agent_config: Option<AgentProfileConfig>,
    pub memory_store: Option<Arc<dyn MemoryStore>>,
    pub active_model_info: Option<ModelInfo>,
    pub env_context: Option<String>,
    pub driver_prompt_hints: Vec<String>,
    pub preloaded_skills: Vec<PreloadedSkill>,
    pub viewer_skills: Vec<ViewerSkillSummary>,
    pub mode_prompts: Vec<String>,
    pub scroll_enabled: Option<bool>,
    pub coding_mode_enabled: Option<bool>,
    pub extras: BTreeMap<String, Value>,
}

impl PromptContext {
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            agent_id: "default".to_string(),
            language: "en".to_string(),
            ..Self::default()
        }
    }

    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = agent_id.into();
        self
    }

    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = language.into();
        self
    }

    pub fn with_heartbeat_enabled(mut self, enabled: bool) -> Self {
        self.heartbeat_enabled = enabled;
        self
    }

    pub fn with_agent_config(mut self, config: AgentProfileConfig) -> Self {
        self.language = config.language.clone();
        self.agent_id = config.id.clone();
        self.agent_config = Some(config);
        self
    }

    pub fn with_memory_store(mut self, store: Arc<dyn MemoryStore>) -> Self {
        self.memory_store = Some(store);
        self
    }

    pub fn with_active_model_info(mut self, info: ModelInfo) -> Self {
        self.active_model_info = Some(info);
        self
    }

    pub fn with_env_context(mut self, env_context: impl Into<String>) -> Self {
        self.env_context = Some(env_context.into());
        self
    }

    pub fn with_project_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.project_dir = Some(dir.into());
        self
    }
}

// ---------------------------------------------------------------------------
// ContextManager trait & ScrollHistoryStore interface signatures
// ---------------------------------------------------------------------------

/// Summary returned by [`ContextManager::compact`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionResult {
    pub compacted: bool,
    pub original_count: usize,
    pub new_count: usize,
    pub original_tokens: usize,
    pub new_tokens: usize,
    pub summary: Option<String>,
}

/// Pluggable context-window strategy (`src/qwenpaw/agents/context/base.py`).
#[async_trait]
pub trait ContextManager: Send + Sync {
    fn name(&self) -> &str;

    /// Prepare the model-ready message list within `max_input_tokens`.
    async fn build_context(
        &self,
        session_id: &str,
        messages: &[Message],
        max_input_tokens: usize,
    ) -> Result<Vec<Message>>;

    /// React to newly persisted messages in the active conversation context.
    async fn on_save(&self, session_id: &str, messages: &[Message]) -> Result<()>;

    /// Compact `messages` in-place; `instruction` is one-shot manual guidance.
    async fn compact(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
        instruction: Option<&str>,
    ) -> Result<CompactionResult>;

    /// Attempt context-overflow recovery; returns `true` if `messages` shortened enough to retry.
    async fn recover_from_overflow(
        &self,
        session_id: &str,
        messages: &mut Vec<Message>,
    ) -> Result<bool>;

    /// Export serializable checkpoint state (e.g. scroll eviction index + summary).
    fn export_state(&self) -> Option<Value> {
        None
    }

    /// Restore checkpoint state previously returned by [`Self::export_state`].
    fn load_state(&self, _state: &Value) -> Result<()> {
        Ok(())
    }
}

/// Durable conversation turn record stored by `ScrollHistoryStore` (`history.db`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub seq: i64,
    pub session_id: String,
    pub agent_id: String,
    pub role: String,
    pub kind: String,
    pub content: String,
    pub headline: Option<String>,
    pub tool_name: Option<String>,
    pub call_id: Option<String>,
    pub dedup_key: Option<String>,
    pub metadata_json: Option<String>,
    pub token_count: i64,
    pub created_at: String,
}

/// Search hit returned by FTS5 / keyword history search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistorySearchHit {
    pub seq: i64,
    pub session_id: String,
    pub agent_id: String,
    pub role: String,
    pub headline: Option<String>,
    pub snippet: String,
    pub score: f64,
    pub created_at: String,
}

/// Input record passed to [`HistoryArchive::append_turn`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NewHistoryTurn {
    pub session_id: String,
    pub agent_id: String,
    pub role: String,
    pub kind: String,
    pub content: String,
    pub headline: Option<String>,
    pub tool_name: Option<String>,
    pub call_id: Option<String>,
    pub dedup_key: Option<String>,
    pub metadata_json: Option<String>,
    pub token_count: i64,
}

/// Shared interface for `history.db` durability so `react.rs` and `commands.rs`
/// can invoke scroll history recall/storage cleanly.
pub trait HistoryArchive: Send + Sync {
    fn append_turn(&self, turn: &NewHistoryTurn) -> Result<i64>;

    fn expand_span(
        &self,
        session_id: &str,
        start_seq: i64,
        end_seq: i64,
    ) -> Result<Vec<HistoryRecord>>;

    fn search(
        &self,
        query: &str,
        agent_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<HistorySearchHit>>;

    fn recall_tool(&self, session_id: &str, call_id: &str) -> Result<Option<HistoryRecord>>;
}

// ---------------------------------------------------------------------------
// StopGate / StopHandler / ModeState shared traits
// ---------------------------------------------------------------------------

/// Decision returned by a [`StopGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopAction {
    /// Gate has no objection / skips.
    #[default]
    #[serde(alias = "bypass")]
    Allow,
    /// Interrupt current stop and inject continuation message.
    #[serde(alias = "interrupt_and_continue")]
    Continue,
    /// Terminate the agent loop immediately.
    Terminate,
}

impl StopAction {
    pub const BYPASS: Self = Self::Allow;
    pub const INTERRUPT_AND_CONTINUE: Self = Self::Continue;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Continue => "continue",
            Self::Terminate => "terminate",
        }
    }
}

/// Structured verdict returned by [`StopGate::evaluate`] and [`StopHandler::evaluate_all`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StopVerdict {
    pub action: StopAction,
    #[serde(default)]
    pub continuation_message: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub reset_peers: bool,
    #[serde(default)]
    pub continuation_metadata: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub inject_on_tool_call: bool,
}

impl StopVerdict {
    pub fn allow() -> Self {
        Self {
            action: StopAction::Allow,
            ..Self::default()
        }
    }

    pub fn terminate(reason: impl Into<String>) -> Self {
        Self {
            action: StopAction::Terminate,
            reason: reason.into(),
            ..Self::default()
        }
    }

    pub fn continue_with(
        continuation_message: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            action: StopAction::Continue,
            continuation_message: continuation_message.into(),
            reason: reason.into(),
            ..Self::default()
        }
    }

    pub fn with_reset_peers(mut self, reset_peers: bool) -> Self {
        self.reset_peers = reset_peers;
        self
    }

    pub fn with_inject_on_tool_call(mut self, inject: bool) -> Self {
        self.inject_on_tool_call = inject;
        self
    }
}

/// Lightweight summary of a tool call observed during a reasoning step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallObservation {
    pub name: String,
    pub arguments_hash: String,
    pub args_preview: String,
    pub is_error: bool,
}

/// Per-session persisted mode state (`mode_state` in session storage).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_mode: Option<String>,
    #[serde(flatten)]
    pub data: BTreeMap<String, Value>,
}

impl ModeState {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.data.get(key)
    }

    pub fn set(&mut self, key: impl Into<String>, value: Value) {
        self.data.insert(key.into(), value);
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        self.data.remove(key)
    }

    pub fn is_mode_active(&self, mode_name: &str) -> bool {
        if self.active_mode.as_deref() == Some(mode_name) {
            return true;
        }
        self.data
            .get(mode_name)
            .and_then(|v| v.get("active"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

/// Snapshot passed to [`StopGate::evaluate`] at a loop boundary.
#[derive(Debug, Clone, Default)]
pub struct StopGateContext {
    pub agent_id: String,
    pub session_id: String,
    pub iteration: u32,
    pub elapsed_secs: f64,
    pub total_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tool_calls: u32,
    pub tool_calls_by_name: BTreeMap<String, u32>,
    pub recent_tool_calls: Vec<ToolCallObservation>,
    pub last_response_text: String,
    pub last_response_had_tool_calls: bool,
    pub messages: Vec<Message>,
    pub mode_state: ModeState,
    pub extras: BTreeMap<String, Value>,
}

/// Composable stop condition gate evaluated by [`StopHandler`].
#[async_trait]
pub trait StopGate: Send + Sync {
    fn name(&self) -> &str;

    fn priority(&self) -> i32 {
        100
    }

    async fn evaluate(&self, ctx: &StopGateContext) -> Result<StopVerdict>;

    fn reset_turn(&self) {}

    fn reset_session(&self) {}
}

/// Universal stop-handler coordinator running registered [`StopGate`]s in priority order.
#[derive(Default)]
pub struct StopHandler {
    gates: RwLock<Vec<Arc<dyn StopGate>>>,
}

impl fmt::Debug for StopHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self
            .gates
            .read()
            .map(|g| g.iter().map(|gate| gate.name().to_string()).collect())
            .unwrap_or_default();
        f.debug_struct("StopHandler")
            .field("gates", &names)
            .finish()
    }
}

impl StopHandler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, gate: Arc<dyn StopGate>) {
        if let Ok(mut guard) = self.gates.write() {
            guard.push(gate);
            guard.sort_by_key(|g| g.priority());
        }
    }

    pub fn unregister(&self, name: &str) -> bool {
        let Ok(mut guard) = self.gates.write() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|g| g.name() != name);
        guard.len() < before
    }

    pub fn replace(&self, mut gates: Vec<Arc<dyn StopGate>>) {
        gates.sort_by_key(|g| g.priority());
        if let Ok(mut guard) = self.gates.write() {
            *guard = gates;
        }
    }

    pub fn gate_names(&self) -> Vec<String> {
        self.gates
            .read()
            .map(|g| g.iter().map(|gate| gate.name().to_string()).collect())
            .unwrap_or_default()
    }

    pub fn reset_turn(&self) {
        if let Ok(guard) = self.gates.read() {
            for gate in guard.iter() {
                gate.reset_turn();
            }
        }
    }

    pub fn reset_session(&self) {
        if let Ok(guard) = self.gates.read() {
            for gate in guard.iter() {
                gate.reset_session();
            }
        }
    }

    /// Evaluate all gates in ascending priority order:
    /// - `Terminate` stops immediately.
    /// - First `Continue` verdict is selected unless a higher-priority `Terminate` fires;
    ///   if `reset_peers` is set, peer gates' turn state is reset.
    /// - If no gates exist or all return `Allow`, returns `StopVerdict::terminate("")`.
    pub async fn evaluate_all(&self, ctx: &StopGateContext) -> Result<StopVerdict> {
        let gates: Vec<Arc<dyn StopGate>> =
            self.gates.read().map(|g| g.clone()).unwrap_or_default();
        if gates.is_empty() {
            return Ok(StopVerdict::terminate(""));
        }

        let mut selected_continue: Option<(StopVerdict, usize)> = None;
        for (idx, gate) in gates.iter().enumerate() {
            let verdict = match gate.evaluate(ctx).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            match verdict.action {
                StopAction::Allow => continue,
                StopAction::Terminate => return Ok(verdict),
                StopAction::Continue => {
                    if selected_continue.is_none() {
                        selected_continue = Some((verdict, idx));
                    }
                }
            }
        }

        match selected_continue {
            Some((verdict, winner_idx)) => {
                if verdict.reset_peers {
                    for (idx, gate) in gates.iter().enumerate() {
                        if idx != winner_idx {
                            gate.reset_turn();
                        }
                    }
                }
                Ok(verdict)
            }
            None => Ok(StopVerdict::terminate("")),
        }
    }
}

/// Execution mode contract implemented by built-in and custom loop modes.
#[async_trait]
pub trait AgentMode: Send + Sync {
    fn name(&self) -> &str;

    fn describe_loop(&self) -> Option<LoopModeInfo>;

    fn is_active(&self, state: &ModeState) -> bool;

    fn prompt_fragment(&self, _state: &ModeState) -> Option<String> {
        None
    }

    fn stop_gates(&self, _state: &ModeState) -> Vec<Arc<dyn StopGate>> {
        Vec::new()
    }

    fn end_session(&self, _session_id: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn http_dtos_serialize_with_exact_golden_field_order() {
        let agent_resp = AgentListResponse {
            agents: vec![AgentSummary {
                id: "default".into(),
                name: "Default Agent".into(),
                description: "desc".into(),
                workspace_dir: "/ws/default".into(),
                enabled: true,
                pinned: true,
                startup_status: AgentStartupStatus::Running,
                backend: "qwenpaw".into(),
                backend_capabilities: BTreeMap::from([("workspace_ui".into(), json!(true))]),
                backend_status: "available".into(),
                backend_plugin_id: None,
                backend_model: None,
                backend_reasoning_effort: None,
                active_model: None,
                managed_by_app: None,
                available_in_chat: true,
            }],
        };
        let s = serde_json::to_string(&agent_resp).unwrap();
        assert_eq!(
            s,
            r#"{"agents":[{"id":"default","name":"Default Agent","description":"desc","workspace_dir":"/ws/default","enabled":true,"pinned":true,"startup_status":"running","backend":"qwenpaw","backend_capabilities":{"workspace_ui":true},"backend_status":"available","backend_plugin_id":null,"backend_model":null,"backend_reasoning_effort":null,"active_model":null,"managed_by_app":null,"available_in_chat":true}]}"#
        );

        let backend = BackendCatalogEntry {
            id: "qwenpaw".into(),
            label: "QwenPaw".into(),
            plugin_id: None,
            status: "available".into(),
            capabilities: BTreeMap::new(),
            config_fields: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&backend).unwrap(),
            r#"{"id":"qwenpaw","label":"QwenPaw","plugin_id":null,"status":"available","capabilities":{},"config_fields":[]}"#
        );

        let rt_status = AgentRuntimeStatus::default();
        assert_eq!(
            serde_json::to_string(&rt_status).unwrap(),
            r#"{"status":"idle","running_task_count":0,"last_run_at":null,"last_finish_at":null}"#
        );

        let thinking = ThinkingView {
            decision_model_configured: false,
            model_source: "global".into(),
            model: Some("kilo-auto/free".into()),
            model_name: Some("Kilo Auto (Free Router)".into()),
            provider_id: Some("kilo".into()),
            model_key: "kilo:kilo-auto/free".into(),
            effective_max_input_length: Some(256000),
            control: default_model_thinking_control(),
            value: ThinkingControl::default(),
            effective: ThinkingControl::default(),
            source: "model".into(),
            reason: None,
        };
        assert_eq!(
            serde_json::to_string(&thinking).unwrap(),
            r#"{"decision_model_configured":false,"model_source":"global","model":"kilo-auto/free","model_name":"Kilo Auto (Free Router)","provider_id":"kilo","model_key":"kilo:kilo-auto/free","effective_max_input_length":256000,"control":{"kind":"unknown","efforts":[],"supports_off":false,"budget_min":null,"budget_max":null,"budget_default":null,"wire":"native"},"value":{"level":"inherit","budget_tokens":null},"effective":{"level":"inherit","budget_tokens":null},"source":"model","reason":null}"#
        );

        let loop_mode = LoopModeInfo {
            id: "default".into(),
            name: "default".into(),
            slash_command: String::new(),
            description: "The standard guarded agent loop.".into(),
            source: "builtin".into(),
            name_i18n: None,
            description_i18n: None,
        };
        assert_eq!(
            serde_json::to_string(&loop_mode).unwrap(),
            r#"{"id":"default","name":"default","slash_command":"","description":"The standard guarded agent loop.","source":"builtin","name_i18n":null,"description_i18n":null}"#
        );

        assert_eq!(
            serde_json::to_string(&LoopModeStatus::default()).unwrap(),
            r#"{"state":"idle","mode":null}"#
        );

        let gate = GateCatalogEntry {
            gate_type: "iteration".into(),
            title: "Iteration limit".into(),
            description: "Stop after a fixed number of loop iterations.".into(),
            category: "limits".into(),
            schema: json!({"type": "object"}),
            cost: "none".into(),
            exclusive_group: None,
        };
        assert_eq!(
            serde_json::to_string(&gate).unwrap(),
            r#"{"type":"iteration","title":"Iteration limit","description":"Stop after a fixed number of loop iterations.","category":"limits","schema":{"type":"object"},"cost":"none","exclusive_group":null}"#
        );

        let coding = CodingModeState {
            enabled: false,
            agent_id: "default".into(),
        };
        assert_eq!(
            serde_json::to_string(&coding).unwrap(),
            r#"{"enabled":false,"agent_id":"default"}"#
        );

        let advisor = AdvisorModeState {
            enabled: false,
            plan_enabled: true,
            followup_enabled: true,
            on_demand_enabled: true,
            max_consults: 32,
            recent_messages: 20,
            intervention: AdvisorInterventionState::default(),
            agent_id: "default".into(),
            advisor_model: Some(ModelSlotConfig {
                provider_id: "kilo".into(),
                model: "kilo-auto/free".into(),
            }),
            worker_model: None,
            advisor_model_override: None,
            worker_model_override: None,
            advisor_thinking: "off".into(),
            main_model: Some(ModelSlotConfig {
                provider_id: "kilo".into(),
                model: "kilo-auto/free".into(),
            }),
            subagent_model: None,
        };
        assert_eq!(
            serde_json::to_string(&advisor).unwrap(),
            r#"{"enabled":false,"plan_enabled":true,"followup_enabled":true,"on_demand_enabled":true,"max_consults":32,"recent_messages":20,"intervention":{"consecutive_failures":3,"window_size":10,"window_failures":4,"cooldown_steps":0,"max_interventions":3},"agent_id":"default","advisor_model":{"provider_id":"kilo","model":"kilo-auto/free"},"worker_model":null,"advisor_model_override":null,"worker_model_override":null,"advisor_thinking":"off","main_model":{"provider_id":"kilo","model":"kilo-auto/free"},"subagent_model":null}"#
        );

        let cmd = AvailableCommandInfo {
            name: "clear".into(),
            description: "Clear the conversation context".into(),
            category: "conversation".into(),
        };
        assert_eq!(
            serde_json::to_string(&cmd).unwrap(),
            r#"{"name":"clear","description":"Clear the conversation context","category":"conversation"}"#
        );
    }

    #[test]
    fn agent_event_round_trips_including_envelope_event() {
        let ev = AgentEvent::EnvelopeEvent(Event {
            object: Some("response".into()),
            status: Some(qwenpaw_types::RunStatus::InProgress),
            data: None,
            extra: BTreeMap::new(),
        });
        let raw = serde_json::to_string(&ev).unwrap();
        let decoded: AgentEvent = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, ev);
    }
}
