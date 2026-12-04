//! Per-agent `Workspace` lifecycle, `TaskTracker`, `ProcessHandler` /
//! `JobDispatcher` / `AcpTurnExecutor` implementations, and runtime query
//! streaming.
//!
//! Mirrors `src/qwenpaw/app/workspace/{workspace,service_factories}.py` and
//! `src/qwenpaw/app/task_tracker.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_core::Stream;
use futures_util::StreamExt;
use qwenpaw_channels::{ChannelAccessControl, ChannelManager, ProcessHandler};
use qwenpaw_config::{AgentProfileConfig, ConfigStore, ModelSlotConfig};
use qwenpaw_hub::LangfuseExporter;
use qwenpaw_memory::MemoryStore;
use qwenpaw_providers::{ChatModel, ProviderManager};
use qwenpaw_sandbox::{PortablePtySpawner, ProcessSpawner, TerminalManager};
use qwenpaw_scheduler::{
    CronManager, DispatchOutcome, HeartbeatConfig, HeartbeatService, HeartbeatTarget,
    JobDispatcher, JobsRepository, JsonJobsRepository, MailAccessControl, MailMonitorService,
};
use qwenpaw_security::{
    ApprovalService, AuditLogger, GovernancePolicy, ResourceGovernor, ScanMode, SecretStore,
    ToolGuardEngine,
};
use qwenpaw_skills_mcp::{McpManager, SkillManager};
use qwenpaw_storage::{
    AgentStatsStore, CheckpointRepo, ConsolePushStore, ConversationEventStore, InboxStore,
    InboxTraceStore, JsonChatRepository, NotificationStore, ReplayStore, SteerStore,
    TokenUsageManager, TranscriptStore,
};
use qwenpaw_tools::{
    AgentToolBridge, Tool, ToolCallTracker, ToolContext, ToolDefinition, ToolOutput, Toolkit,
    WorkspaceFileService,
};
use qwenpaw_types::{
    AgentRequest, ChatSpec, ChatUpdate, ContentBlock, CronJobSpec, CronTriggerKind, Event, Message,
    MessageType, QwenPawError, Result, Role, RunStatus, RuntimeSnapshot, SessionSource,
    DEFAULT_CHANNEL,
};
use qwenpaw_utils::EnvStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::acp::{
    AcpEventStream, AcpModelInfo, AcpNewSessionResult, AcpPromptRequest, AcpService,
    AcpSessionConfig, AcpTurnExecutor,
};
use crate::bridges::{
    build_memory_store, sync_mcp_tools_best_effort, AgentWorkspaceEnv, ScannerSkillHook,
    SecuritySecretResolver,
};
use crate::chat_service::{AutoTitleGenerator, ChatService};
use crate::commands::{
    CommandContext, CommandOutcome, CommandRuntimeHooks, SlashCommandRegistry, QWENPAW_VERSION,
};
use crate::context::{NativeContextManager, ScrollContextManager, ScrollHistoryStore};
use crate::loops::{
    build_default_stop_handler, build_loop_catalog, build_loop_status, AdvisorMode,
    AdvisorModeService, CodingMode, CustomLoopMode, DefaultMode, GateCatalog, GoalMode,
    MissionMode,
};
use crate::portability::{ImportJobManager, ProviderImportService};
use crate::prompt::{
    ensure_workspace_md_file, list_system_prompt_files, AgentPromptBuilder, PromptManager,
};
use crate::react::{AgentRuntime, SseEnvelope};
use crate::types::{
    config_slot_to_provider, provider_slot_to_config, AdvisorModeState, AgentEvent, AgentMode,
    AgentRuntimeStatus, AvailableCommandInfo, CodingModeState, ContextManager, LoopModeInfo,
    LoopModeStatus, ModeState, StopHandler,
};

/// Emitted to reconnect subscribers right after buffered replay events (`task_tracker.py`).
pub const REPLAY_END_SSE: &str = "data: {\"type\":\"replay_end\"}\n\n";
/// Emitted when a subscriber overflows or replay buffer was evicted.
pub const RECONNECT_REQUIRED_SSE: &str = "data: {\"type\":\"reconnect_required\"}\n\n";

const DEFAULT_COMPLETED_RUN_MAX: usize = 16;
const DEFAULT_BROADCAST_CAPACITY: usize = 256;

// ---------------------------------------------------------------------------
// TaskTracker (`app/task_tracker.py`)
// ---------------------------------------------------------------------------

/// Status of one background inter-agent task submitted via `submit_to_agent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackgroundAgentTaskView {
    pub task_id: String,
    pub from_agent: String,
    pub to_agent: String,
    pub session_id: String,
    pub status: String,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

struct BackgroundTaskEntry {
    view: BackgroundAgentTaskView,
    cancel_token: CancellationToken,
}

struct RunEntry {
    cancel_token: CancellationToken,
    replay: ReplayStore,
    broadcaster: broadcast::Sender<String>,
    done_tx: watch::Sender<bool>,
    running: RwLock<bool>,
    #[allow(dead_code)]
    start_time: DateTime<Utc>,
    #[allow(dead_code)]
    finish_time: RwLock<Option<DateTime<Utc>>>,
}

/// Per-agent run tracker: active SSE chat streams, replay buffers, cancellation
/// tokens, global runtime status, and background inter-agent task registry.
pub struct TaskTracker {
    runs: tokio::sync::Mutex<HashMap<String, Arc<RunEntry>>>,
    completed_order: tokio::sync::Mutex<VecDeque<String>>,
    completed_run_max: usize,
    last_run_at: RwLock<Option<DateTime<Utc>>>,
    last_finish_at: RwLock<Option<DateTime<Utc>>>,
    agent_tasks: RwLock<HashMap<String, BackgroundTaskEntry>>,
}

impl Default for TaskTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for TaskTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskTracker")
            .field("completed_run_max", &self.completed_run_max)
            .finish()
    }
}

impl TaskTracker {
    pub fn new() -> Self {
        Self {
            runs: tokio::sync::Mutex::new(HashMap::new()),
            completed_order: tokio::sync::Mutex::new(VecDeque::new()),
            completed_run_max: DEFAULT_COMPLETED_RUN_MAX,
            last_run_at: RwLock::new(None),
            last_finish_at: RwLock::new(None),
            agent_tasks: RwLock::new(HashMap::new()),
        }
    }

    /// Begin tracking a run for `chat_id`, returning its [`CancellationToken`].
    pub async fn begin_run(&self, chat_id: &str) -> Result<CancellationToken> {
        let mut runs = self.runs.lock().await;
        if let Some(existing) = runs.get(chat_id) {
            if existing.running.read().is_ok_and(|r| *r) {
                return Err(QwenPawError::AgentState(format!(
                    "Chat '{chat_id}' already has an active run"
                )));
            }
        }
        let now = Utc::now();
        let cancel = CancellationToken::new();
        let (broadcaster, _) = broadcast::channel(DEFAULT_BROADCAST_CAPACITY);
        let (done_tx, _) = watch::channel(false);
        let entry = Arc::new(RunEntry {
            cancel_token: cancel.clone(),
            replay: ReplayStore::default(),
            broadcaster,
            done_tx,
            running: RwLock::new(true),
            start_time: now,
            finish_time: RwLock::new(None),
        });
        runs.insert(chat_id.to_string(), entry);
        if let Ok(mut ts) = self.last_run_at.write() {
            *ts = Some(now);
        }
        Ok(cancel)
    }

    /// Publish an SSE `Event` into `chat_id`'s replay buffer and live subscribers.
    pub async fn publish_event(&self, chat_id: &str, event: &Event) {
        let Ok(json_str) = serde_json::to_string(event) else {
            return;
        };
        let sse = format!("data: {json_str}\n\n");
        let entry = {
            let runs = self.runs.lock().await;
            runs.get(chat_id).cloned()
        };
        if let Some(entry) = entry {
            entry.replay.append(sse.clone(), None);
            let _ = entry.broadcaster.send(sse);
        }
    }

    /// Publish raw SSE payload into `chat_id`'s replay buffer and live subscribers.
    pub async fn publish_raw_sse(&self, chat_id: &str, sse: impl Into<String>) {
        let sse = sse.into();
        let entry = {
            let runs = self.runs.lock().await;
            runs.get(chat_id).cloned()
        };
        if let Some(entry) = entry {
            entry.replay.append(sse.clone(), None);
            let _ = entry.broadcaster.send(sse);
        }
    }

    /// Mark `chat_id`'s run complete, notifying subscribers and capping retained terminal replays.
    pub async fn finish_run(&self, chat_id: &str) {
        let now = Utc::now();
        let entry = {
            let runs = self.runs.lock().await;
            runs.get(chat_id).cloned()
        };
        if let Some(entry) = entry {
            if let Ok(mut r) = entry.running.write() {
                *r = false;
            }
            if let Ok(mut ft) = entry.finish_time.write() {
                *ft = Some(now);
            }
            let _ = entry.done_tx.send(true);
            if let Ok(mut ts) = self.last_finish_at.write() {
                *ts = Some(now);
            }
        }

        let mut order = self.completed_order.lock().await;
        order.retain(|k| k != chat_id);
        order.push_back(chat_id.to_string());
        while order.len() > self.completed_run_max {
            if let Some(evict_id) = order.pop_front() {
                let mut runs = self.runs.lock().await;
                if let Some(e) = runs.get(&evict_id) {
                    if e.running.read().is_ok_and(|r| !*r) {
                        runs.remove(&evict_id);
                    }
                }
            }
        }
    }

    /// Subscribe to buffered replay + live SSE frames for `chat_id`.
    pub async fn subscribe(
        &self,
        chat_id: &str,
    ) -> Option<Pin<Box<dyn Stream<Item = String> + Send>>> {
        let entry = {
            let runs = self.runs.lock().await;
            runs.get(chat_id).cloned()
        }?;

        let replay_frames = entry.replay.capture();
        let is_running = entry.running.read().is_ok_and(|r| *r);
        let mut rx = entry.broadcaster.subscribe();
        let mut done_rx = entry.done_tx.subscribe();

        let (tx, mpsc_rx) = mpsc::channel::<String>(256);
        tokio::spawn(async move {
            for frame in replay_frames {
                if tx.send(frame).await.is_err() {
                    return;
                }
            }
            if tx.send(REPLAY_END_SSE.to_string()).await.is_err() {
                return;
            }
            if !is_running {
                return;
            }
            loop {
                tokio::select! {
                    biased;
                    msg = rx.recv() => {
                        match msg {
                            Ok(frame) => {
                                if tx.send(frame).await.is_err() {
                                    return;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let _ = tx.send(RECONNECT_REQUIRED_SSE.to_string()).await;
                                return;
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                return;
                            }
                        }
                    }
                    changed = done_rx.changed() => {
                        if changed.is_err() || *done_rx.borrow() {
                            while let Ok(frame) = rx.try_recv() {
                                if tx.send(frame).await.is_err() {
                                    return;
                                }
                            }
                            return;
                        }
                    }
                }
            }
        });

        Some(Box::pin(mpsc_stream(mpsc_rx)))
    }

    /// Return `"running"` or `"idle"` for a single `chat_id`.
    pub async fn get_status(&self, chat_id: &str) -> String {
        let runs = self.runs.lock().await;
        match runs.get(chat_id) {
            Some(e) if e.running.read().is_ok_and(|r| *r) => "running".to_string(),
            _ => "idle".to_string(),
        }
    }

    /// Return aggregated live statuses for every currently active chat run (`chat_id -> "running"`).
    pub async fn active_chat_statuses(&self) -> HashMap<String, String> {
        let runs = self.runs.lock().await;
        runs.iter()
            .filter(|(_, e)| e.running.read().is_ok_and(|r| *r))
            .map(|(k, _)| (k.clone(), "running".to_string()))
            .collect()
    }

    /// Return agent-wide [`AgentRuntimeStatus`] (`GET /api/agents/{id}/agent-status`).
    pub async fn get_global_status(&self) -> AgentRuntimeStatus {
        let runs = self.runs.lock().await;
        let running_count = runs
            .values()
            .filter(|e| e.running.read().is_ok_and(|r| *r))
            .count();
        let last_run_at = self.last_run_at.read().ok().and_then(|g| *g);
        let last_finish_at = self.last_finish_at.read().ok().and_then(|g| *g);
        if running_count > 0 {
            AgentRuntimeStatus::running(running_count, last_run_at, last_finish_at)
        } else {
            AgentRuntimeStatus::idle(last_run_at, last_finish_at)
        }
    }

    /// Cancel an active run for `chat_id`. Returns `true` if a running task was signalled.
    pub async fn stop_run(&self, chat_id: &str) -> bool {
        let runs = self.runs.lock().await;
        if let Some(entry) = runs.get(chat_id) {
            if entry.running.read().is_ok_and(|r| *r) {
                entry.cancel_token.cancel();
                return true;
            }
        }
        false
    }

    /// Cancel all currently running chat executions.
    pub async fn stop_all_runs(&self) {
        let entries: Vec<Arc<RunEntry>> = {
            let runs = self.runs.lock().await;
            runs.values().cloned().collect()
        };
        for entry in entries {
            if entry.running.read().is_ok_and(|r| *r) {
                entry.cancel_token.cancel();
            }
        }
    }

    // ----- Background inter-agent tasks -----

    /// Submit an async background task and return its generated `task_id`.
    pub fn submit_task<F, Fut>(
        self: &Arc<Self>,
        from_agent: impl Into<String>,
        to_agent: impl Into<String>,
        session_id: impl Into<String>,
        work: F,
    ) -> String
    where
        F: FnOnce(CancellationToken) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Value>> + Send + 'static,
    {
        let task_id = format!("task_{}", Uuid::new_v4().simple());
        let cancel_token = CancellationToken::new();
        let view = BackgroundAgentTaskView {
            task_id: task_id.clone(),
            from_agent: from_agent.into(),
            to_agent: to_agent.into(),
            session_id: session_id.into(),
            status: "running".to_string(),
            result: None,
            error: None,
            created_at: Utc::now(),
            completed_at: None,
        };
        if let Ok(mut guard) = self.agent_tasks.write() {
            guard.insert(
                task_id.clone(),
                BackgroundTaskEntry {
                    view,
                    cancel_token: cancel_token.clone(),
                },
            );
        }

        enum TaskRunOutcome {
            Done(Result<Value>),
            Cancelled,
        }

        let tracker = Arc::clone(self);
        let tid = task_id.clone();
        tokio::spawn(async move {
            let outcome = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => TaskRunOutcome::Cancelled,
                res = work(cancel_token.clone()) => TaskRunOutcome::Done(res),
            };
            if let Ok(mut guard) = tracker.agent_tasks.write() {
                if let Some(entry) = guard.get_mut(&tid) {
                    entry.view.completed_at = Some(Utc::now());
                    match outcome {
                        TaskRunOutcome::Done(Ok(val)) => {
                            entry.view.status = "completed".to_string();
                            entry.view.result = Some(val);
                        }
                        TaskRunOutcome::Cancelled => {
                            entry.view.status = "cancelled".to_string();
                            entry.view.error = Some("task cancelled".to_string());
                        }
                        TaskRunOutcome::Done(Err(err)) => {
                            entry.view.status = "failed".to_string();
                            entry.view.error = Some(err.to_string());
                        }
                    }
                }
            }
        });

        task_id
    }

    pub fn get_task(&self, task_id: &str) -> Option<BackgroundAgentTaskView> {
        self.agent_tasks
            .read()
            .ok()
            .and_then(|g| g.get(task_id).map(|e| e.view.clone()))
    }

    pub fn list_tasks(&self) -> Vec<BackgroundAgentTaskView> {
        self.agent_tasks
            .read()
            .map(|g| g.values().map(|e| e.view.clone()).collect())
            .unwrap_or_default()
    }

    pub fn cancel_task(&self, task_id: &str) -> bool {
        if let Ok(guard) = self.agent_tasks.read() {
            if let Some(entry) = guard.get(task_id) {
                entry.cancel_token.cancel();
                return true;
            }
        }
        false
    }
}

fn mpsc_stream<T: Send + 'static>(rx: mpsc::Receiver<T>) -> impl Stream<Item = T> + Send + 'static {
    futures_util::stream::unfold(rx, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    })
}

// ---------------------------------------------------------------------------
// AgentBridgeToolWrapper (wires MultiAgentManager bridge into Toolkit calls)
// ---------------------------------------------------------------------------

struct AgentBridgeToolWrapper {
    inner: Arc<dyn Tool>,
    bridge: Arc<dyn AgentToolBridge>,
    config_store: ConfigStore,
}

#[async_trait]
impl Tool for AgentBridgeToolWrapper {
    fn definition(&self) -> ToolDefinition {
        self.inner.definition()
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
        let mut patched = ctx.clone();
        patched.agent_bridge = Some(Arc::clone(&self.bridge));
        if patched.config_store.is_none() {
            patched.config_store = Some(Arc::new(self.config_store.clone()));
        }
        self.inner.call(&patched, args).await
    }
}

const BRIDGE_TOOL_NAMES: &[&str] = &[
    "list_agents",
    "chat_with_agent",
    "submit_to_agent",
    "check_agent_task",
    "spawn_subagent",
    "delegate_external_agent",
];

// ---------------------------------------------------------------------------
// Workspace Runtime Command Bridge
// ---------------------------------------------------------------------------

struct WorkspaceCommandBridge {
    agent_id: String,
    workspace_dir: PathBuf,
    config: Arc<RwLock<AgentProfileConfig>>,
    provider_manager: Arc<ProviderManager>,
    transcript_store: Arc<TranscriptStore>,
    context_manager: Arc<RwLock<Arc<dyn ContextManager>>>,
    checkpoint_repo: Option<Arc<CheckpointRepo>>,
    jobs_repo: Arc<JsonJobsRepository>,
    task_tracker: Arc<TaskTracker>,
    advisor_mode: Arc<AdvisorMode>,
}

#[async_trait]
impl CommandRuntimeHooks for WorkspaceCommandBridge {
    async fn handle_command(
        &self,
        ctx: &CommandContext,
        command: &str,
        args: &str,
    ) -> Result<Option<CommandOutcome>> {
        let session_id = if ctx.session_id.is_empty() {
            "default"
        } else {
            ctx.session_id.as_str()
        };

        match command {
            "clear" | "new" => {
                let empty_snap = RuntimeSnapshot {
                    state: BTreeMap::new(),
                    context_generation: 0,
                    current_usage: None,
                };
                let _ = self
                    .transcript_store
                    .save_runtime_snapshot(session_id, &empty_snap);
                let mut meta = BTreeMap::new();
                meta.insert("context_reset".to_string(), json!(true));
                Ok(Some(CommandOutcome::reply_with_metadata(
                    "Conversation context cleared.",
                    meta,
                )))
            }
            "compact" => {
                let cm = self.context_manager.read().ok().map(|g| Arc::clone(&*g));
                if let Some(cm) = cm {
                    let mut msgs = self
                        .transcript_store
                        .load_runtime_snapshot(session_id)
                        .ok()
                        .flatten()
                        .and_then(|s| s.state.get("context").cloned())
                        .and_then(|v| serde_json::from_value::<Vec<Message>>(v).ok())
                        .unwrap_or_default();
                    let instruction = (!args.trim().is_empty()).then_some(args.trim());
                    let res = cm.compact(session_id, &mut msgs, instruction).await?;
                    Ok(Some(CommandOutcome::reply(format!(
                        "Compacted context: {} -> {} messages ({} -> {} est. tokens).",
                        res.original_count, res.new_count, res.original_tokens, res.new_tokens
                    ))))
                } else {
                    Ok(Some(CommandOutcome::reply("No context manager active.")))
                }
            }
            "history" => {
                let count = self
                    .transcript_store
                    .page_user_messages(session_id, None, 20)
                    .map(|p| p.items.len())
                    .unwrap_or(0);
                Ok(Some(CommandOutcome::reply(format!(
                    "Session `{session_id}` has {count} recorded user message(s)."
                ))))
            }
            "stop" => {
                let cancelled = self.task_tracker.stop_run(session_id).await;
                Ok(Some(CommandOutcome::reply(if cancelled {
                    "Stopped active run."
                } else {
                    "No active run in this session."
                })))
            }
            "model" => {
                let trimmed = args.trim();
                if trimmed.is_empty() {
                    let cfg = self.config.read().map(|c| c.clone()).unwrap_or_else(|_| {
                        AgentProfileConfig::new(
                            &self.agent_id,
                            &self.agent_id,
                            self.workspace_dir.to_string_lossy(),
                        )
                    });
                    let slot = cfg
                        .active_model
                        .map(|m| format!("{}:{}", m.provider_id, m.model))
                        .or_else(|| {
                            self.provider_manager
                                .active_models()
                                .active_llm
                                .map(|m| format!("{}:{}", m.provider_id, m.model))
                        })
                        .unwrap_or_else(|| "(none configured)".to_string());
                    return Ok(Some(CommandOutcome::reply(format!(
                        "Active model: `{slot}`"
                    ))));
                }
                Ok(Some(CommandOutcome::reply(format!(
                    "Requested model `{trimmed}` (persisted model changes use `/api/models/active`)."
                ))))
            }
            "checkpoint" => {
                let Some(ref repo) = self.checkpoint_repo else {
                    return Ok(Some(CommandOutcome::reply(
                        "Checkpoints are unavailable for this workspace.",
                    )));
                };
                let sub = args.split_whitespace().next().unwrap_or("timeline");
                match sub {
                    "snapshot" => {
                        let name = format!("snap_{}", Utc::now().timestamp_millis());
                        let res = repo.create_snapshot(
                            session_id,
                            "manual",
                            &name,
                            "Manual checkpoint",
                            None,
                            "console",
                        )?;
                        Ok(Some(CommandOutcome::reply(format!(
                            "Checkpoint snapshot created: `{}`",
                            res.commit
                        ))))
                    }
                    _ => {
                        let entries = repo.list_checkpoints(None, Some(20))?;
                        Ok(Some(CommandOutcome::reply(format!(
                            "Checkpoints available: {} entry/entries.",
                            entries.len()
                        ))))
                    }
                }
            }
            "cron-list" => {
                let jobs = self.jobs_repo.load().await?.jobs;
                if jobs.is_empty() {
                    Ok(Some(CommandOutcome::reply("No cron jobs configured.")))
                } else {
                    let lines: Vec<String> = jobs
                        .iter()
                        .map(|j| {
                            format!(
                                "- `{}` ({}) [{}]",
                                j.id.as_deref().unwrap_or("?"),
                                j.name,
                                if j.enabled { "enabled" } else { "disabled" }
                            )
                        })
                        .collect();
                    Ok(Some(CommandOutcome::reply(lines.join("\n"))))
                }
            }
            "advisor" => {
                let arg = args.trim().to_ascii_lowercase();
                let enable = !matches!(arg.as_str(), "off" | "disable" | "stop");
                let cfg = self
                    .config
                    .read()
                    .ok()
                    .map(|c| c.advisor_mode.intervention.clone());
                self.advisor_mode
                    .set_session_override(session_id, enable, cfg.as_ref(), None);
                Ok(Some(CommandOutcome::reply(if enable {
                    "Advisor mode enabled for this session."
                } else {
                    "Advisor mode disabled for this session."
                })))
            }
            "version" => Ok(Some(CommandOutcome::reply(format!(
                "QwenPaw v{QWENPAW_VERSION}"
            )))),
            _ => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// AcpSessionRecord (tracks per-ACP-session runtime overrides)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct AcpSessionRecord {
    user_id: String,
    project_dir: Option<PathBuf>,
    cancel_token: Option<CancellationToken>,
    model_override: Option<ModelSlotConfig>,
    mode: String,
}

// ---------------------------------------------------------------------------
// Workspace
// ---------------------------------------------------------------------------

/// Encapsulates a complete independent QwenPaw agent runtime and all per-agent
/// persistence, security, tool, scheduler, channel, portability, and ACP services.
pub struct Workspace {
    pub agent_id: String,
    pub workspace_dir: PathBuf,
    pub root_working_dir: PathBuf,
    pub secret_dir: PathBuf,

    // Security & Config
    pub secret_store: Arc<SecretStore>,
    pub config_store: ConfigStore,
    pub env_store: EnvStore,
    pub config: Arc<RwLock<AgentProfileConfig>>,
    pub guard_engine: Arc<ToolGuardEngine>,
    pub governance_policy: Arc<RwLock<GovernancePolicy>>,
    pub resource_governor: Arc<Mutex<ResourceGovernor>>,
    pub audit_logger: Arc<AuditLogger>,
    pub approval_service: Arc<ApprovalService>,

    // Providers & Models
    pub provider_manager: Arc<ProviderManager>,
    pub override_model: Arc<RwLock<Option<Arc<dyn ChatModel>>>>,

    // Storage & Chat
    pub chat_repo: Arc<JsonChatRepository>,
    pub transcript_store: Arc<TranscriptStore>,
    pub event_store: Arc<ConversationEventStore>,
    pub chat_service: Arc<ChatService>,
    pub token_usage: Arc<TokenUsageManager>,
    pub agent_stats: Arc<AgentStatsStore>,
    pub checkpoint_repo: Option<Arc<CheckpointRepo>>,
    pub workspace_files: Arc<WorkspaceFileService>,

    // Inbox / Notifications / Replay
    pub console_push: Arc<ConsolePushStore>,
    pub notification_store: Arc<NotificationStore>,
    pub inbox_store: Arc<InboxStore>,
    pub inbox_trace_store: Arc<InboxTraceStore>,
    pub replay_store: Arc<ReplayStore>,

    // Tools / Skills / MCP / Sandbox
    pub skill_manager: Arc<SkillManager>,
    pub mcp_manager: Arc<McpManager>,
    pub toolkit: Arc<Toolkit>,
    pub tool_call_tracker: Arc<ToolCallTracker>,
    pub terminal_manager: Arc<TerminalManager>,
    pub process_spawner: Arc<dyn ProcessSpawner>,

    // Memory / Context / Prompt / Commands / Loops
    pub memory_store: Arc<RwLock<Option<Arc<dyn MemoryStore>>>>,
    pub prompt_manager: Arc<RwLock<PromptManager>>,
    pub commands: Arc<tokio::sync::RwLock<SlashCommandRegistry>>,
    pub stop_handler: Arc<StopHandler>,
    pub context_manager: Arc<RwLock<Arc<dyn ContextManager>>>,
    pub scroll_history: Arc<RwLock<Option<Arc<ScrollHistoryStore>>>>,
    pub modes: Arc<RwLock<Vec<Arc<dyn AgentMode>>>>,
    pub advisor_mode: Arc<AdvisorMode>,
    pub gate_catalog: GateCatalog,
    pub langfuse: Arc<RwLock<Option<Arc<LangfuseExporter>>>>,

    // Schedulers / Channels / Tasks / Portability / ACP
    pub jobs_repo: Arc<JsonJobsRepository>,
    pub cron_manager: tokio::sync::RwLock<Option<Arc<CronManager>>>,
    pub heartbeat_service: tokio::sync::RwLock<Option<Arc<HeartbeatService>>>,
    pub mail_acl: Arc<MailAccessControl>,
    pub mail_monitor: tokio::sync::RwLock<Option<Arc<MailMonitorService>>>,
    pub channel_acl: Arc<ChannelAccessControl>,
    pub channel_manager: Arc<ChannelManager>,
    pub task_tracker: Arc<TaskTracker>,
    pub import_service: Arc<ProviderImportService>,
    pub import_job_manager: Arc<ImportJobManager>,
    pub acp_service: Arc<AcpService>,

    // Lifecycle & bridges
    pub cron_start_paused: RwLock<bool>,
    started: RwLock<bool>,
    acp_sessions: tokio::sync::RwLock<HashMap<String, AcpSessionRecord>>,
    command_bridge: Arc<WorkspaceCommandBridge>,
}

impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workspace")
            .field("agent_id", &self.agent_id)
            .field("workspace_dir", &self.workspace_dir)
            .finish()
    }
}

impl Workspace {
    /// Construct a standalone workspace rooted at `workspace_dir` (convenient for tests).
    pub fn new(agent_id: impl Into<String>, workspace_dir: impl Into<PathBuf>) -> Self {
        let ws = workspace_dir.into();
        let root = ws.parent().unwrap_or(&ws).to_path_buf();
        let secret = root.join(".secret");
        Self::open_in_dirs(agent_id, ws, root, secret)
            .expect("Workspace::new should initialize cleanly")
    }

    /// Synchronously open and initialize all per-agent stores and services.
    pub fn open_in_dirs(
        agent_id: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
        root_working_dir: impl Into<PathBuf>,
        secret_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let agent_id = agent_id.into();
        let workspace_dir = workspace_dir.into();
        let root_working_dir = root_working_dir.into();
        let secret_dir = secret_dir.into();

        fs::create_dir_all(&workspace_dir)?;
        fs::create_dir_all(workspace_dir.join("sessions"))?;
        fs::create_dir_all(workspace_dir.join("memory"))?;
        fs::create_dir_all(workspace_dir.join("skills"))?;

        let env_bundle = AgentWorkspaceEnv::open(&root_working_dir, &secret_dir);
        let secret_store = env_bundle.secret_store.clone();
        let value_cipher = env_bundle.value_cipher.clone();
        let secret_resolver = Arc::new(SecuritySecretResolver::new(Arc::clone(&secret_store)));

        let config_store = value_cipher.open_config_store(&root_working_dir);
        let env_store = value_cipher.open_env_store(secret_dir.join("envs.json"));
        let agent_config = config_store.load_agent_config(&agent_id, &workspace_dir)?;

        let guard_engine = Arc::new(ToolGuardEngine::new());
        let project_dir = agent_config
            .project_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let extra_dirs: Vec<String> = agent_config
            .project_dirs
            .iter()
            .filter_map(|m| m.get("path").and_then(Value::as_str).map(str::to_string))
            .collect();
        let governance_policy = Arc::new(RwLock::new(GovernancePolicy::create_default(
            &workspace_dir.to_string_lossy(),
            project_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .as_deref()
                .unwrap_or(""),
            &extra_dirs,
        )));
        let audit_logger = Arc::new(AuditLogger::open(Some(
            &root_working_dir.join("governance"),
        ))?);
        let extra_dir_paths: Vec<PathBuf> = extra_dirs.iter().map(PathBuf::from).collect();
        let mut gov = ResourceGovernor::new(
            &workspace_dir,
            Some(root_working_dir.join("governance")),
            project_dir.clone(),
            &extra_dir_paths,
        );
        gov.start()?;
        let resource_governor = Arc::new(Mutex::new(gov));
        let approval_service = Arc::new(ApprovalService::new());

        let provider_manager = Arc::new(ProviderManager::new(&secret_dir, secret_resolver)?);

        let chat_repo = Arc::new(JsonChatRepository::new(workspace_dir.join("chats.json")));
        let transcript_store =
            Arc::new(TranscriptStore::open(workspace_dir.join("transcripts.db"))?);
        let event_store = Arc::new(ConversationEventStore::open(
            workspace_dir.join("events.db"),
        )?);
        let token_usage = Arc::new(TokenUsageManager::new(
            workspace_dir.join("token_usage.json"),
        ));
        let agent_stats = Arc::new(AgentStatsStore::new(workspace_dir.join("agent_stats.json")));
        let chat_service = Arc::new(
            ChatService::new(
                Arc::clone(&chat_repo),
                Arc::clone(&transcript_store),
                Arc::clone(&token_usage),
            )
            .with_event_store(Arc::clone(&event_store))
            .with_agent_id(&agent_id)
            .with_workspace_dir(&workspace_dir),
        );

        let checkpoint_repo =
            CheckpointRepo::init_or_open(workspace_dir.join("checkpoints.git"), &workspace_dir)
                .ok()
                .map(Arc::new);
        let workspace_files = Arc::new(WorkspaceFileService::new(&workspace_dir));

        let console_push = Arc::new(ConsolePushStore::new());
        let notification_store = Arc::new(NotificationStore::new());
        let inbox_store = Arc::new(InboxStore::new(
            workspace_dir.join("inbox_events.json"),
            Some((*notification_store).clone()),
        ));
        let inbox_trace_store = Arc::new(InboxTraceStore::new(workspace_dir.join("inbox_traces")));
        let replay_store = Arc::new(ReplayStore::default());

        let scan_mode = agent_config
            .security
            .as_ref()
            .map(|s| s.skill_scanner.mode.trim().to_ascii_lowercase())
            .map(|m| match m.as_str() {
                "off" => ScanMode::Off,
                "warn" => ScanMode::Warn,
                _ => ScanMode::Block,
            })
            .unwrap_or(ScanMode::Block);
        let scan_hook = Arc::new(ScannerSkillHook::with_working_dir(
            &root_working_dir,
            scan_mode,
        ));
        let skill_manager = Arc::new(
            SkillManager::new(workspace_dir.clone(), root_working_dir.join("skill_pool"))
                .with_scan_hook(scan_hook),
        );
        let mcp_manager = Arc::new(McpManager::new(Some(workspace_dir.join("mcp.json"))));
        let toolkit = Arc::new(Toolkit::with_builtins());
        let tool_call_tracker = Arc::new(ToolCallTracker::new());
        let process_spawner: Arc<dyn ProcessSpawner> = Arc::new(PortablePtySpawner::new());
        let terminal_manager =
            Arc::new(TerminalManager::with_spawner(Arc::clone(&process_spawner)));

        let memory_store_opt = build_memory_store(&agent_config, &workspace_dir)?;
        let memory_store = Arc::new(RwLock::new(memory_store_opt));

        let prompt_manager = Arc::new(RwLock::new(PromptManager::with_defaults()));
        let commands = Arc::new(tokio::sync::RwLock::new(
            SlashCommandRegistry::with_defaults(),
        ));
        let stop_handler = Arc::new(build_default_stop_handler(&agent_config.running));

        let (context_mgr, scroll_hist): (Arc<dyn ContextManager>, Option<Arc<ScrollHistoryStore>>) =
            if agent_config
                .running
                .light_context_config
                .strategy
                .eq_ignore_ascii_case("scroll")
            {
                let scm = ScrollContextManager::open_in_workspace(
                    &workspace_dir,
                    "default",
                    Some(agent_id.clone()),
                    agent_config.running.light_context_config.clone(),
                )?
                .with_language(&agent_config.language);
                let hist = Arc::clone(scm.history());
                (Arc::new(scm), Some(hist))
            } else {
                (Arc::new(NativeContextManager::new()), None)
            };
        let context_manager = Arc::new(RwLock::new(context_mgr));
        let scroll_history = Arc::new(RwLock::new(scroll_hist));

        let gate_catalog = GateCatalog::with_defaults();
        let advisor_mode = Arc::new(AdvisorMode::new(agent_config.advisor_mode.enabled));
        let modes_vec =
            Self::build_modes_for_config(&agent_config, Arc::clone(&advisor_mode), &gate_catalog);
        let modes = Arc::new(RwLock::new(modes_vec));

        let jobs_repo = Arc::new(JsonJobsRepository::new(workspace_dir.join("jobs.json")));
        let mail_acl = Arc::new(MailAccessControl::new(workspace_dir.join("mail_acl.json"))?);
        let channel_acl = Arc::new(ChannelAccessControl::for_workspace(Some(&workspace_dir)));
        let channel_manager = Arc::new(ChannelManager::new(Arc::clone(&channel_acl)));
        let task_tracker = Arc::new(TaskTracker::new());

        let import_service = Arc::new(ProviderImportService::new());
        let import_job_manager =
            Arc::new(ImportJobManager::with_service(Arc::clone(&import_service)));
        let acp_cfg = agent_config.acp.clone().unwrap_or_default();
        let acp_service = Arc::new(AcpService::with_config(
            Arc::clone(&process_spawner),
            acp_cfg,
            Some(agent_id.clone()),
        ));

        let config = Arc::new(RwLock::new(agent_config));
        let command_bridge = Arc::new(WorkspaceCommandBridge {
            agent_id: agent_id.clone(),
            workspace_dir: workspace_dir.clone(),
            config: Arc::clone(&config),
            provider_manager: Arc::clone(&provider_manager),
            transcript_store: Arc::clone(&transcript_store),
            context_manager: Arc::clone(&context_manager),
            checkpoint_repo: checkpoint_repo.clone(),
            jobs_repo: Arc::clone(&jobs_repo),
            task_tracker: Arc::clone(&task_tracker),
            advisor_mode: Arc::clone(&advisor_mode),
        });

        Ok(Self {
            agent_id,
            workspace_dir,
            root_working_dir,
            secret_dir,
            secret_store,
            config_store,
            env_store,
            config,
            guard_engine,
            governance_policy,
            resource_governor,
            audit_logger,
            approval_service,
            provider_manager,
            override_model: Arc::new(RwLock::new(None)),
            chat_repo,
            transcript_store,
            event_store,
            chat_service,
            token_usage,
            agent_stats,
            checkpoint_repo,
            workspace_files,
            console_push,
            notification_store,
            inbox_store,
            inbox_trace_store,
            replay_store,
            skill_manager,
            mcp_manager,
            toolkit,
            tool_call_tracker,
            terminal_manager,
            process_spawner,
            memory_store,
            prompt_manager,
            commands,
            stop_handler,
            context_manager,
            scroll_history,
            modes,
            advisor_mode,
            gate_catalog,
            langfuse: Arc::new(RwLock::new(None)),
            jobs_repo,
            cron_manager: tokio::sync::RwLock::new(None),
            heartbeat_service: tokio::sync::RwLock::new(None),
            mail_acl,
            mail_monitor: tokio::sync::RwLock::new(None),
            channel_acl,
            channel_manager,
            task_tracker,
            import_service,
            import_job_manager,
            acp_service,
            cron_start_paused: RwLock::new(false),
            started: RwLock::new(false),
            acp_sessions: tokio::sync::RwLock::new(HashMap::new()),
            command_bridge,
        })
    }

    /// Initialize and return an `Arc<Workspace>` ready for `start()`.
    pub async fn load_or_init(
        agent_id: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
        root_working_dir: impl Into<PathBuf>,
        secret_dir: impl Into<PathBuf>,
    ) -> Result<Arc<Self>> {
        let ws = Self::open_in_dirs(agent_id, workspace_dir, root_working_dir, secret_dir)?;
        Ok(Arc::new(ws))
    }

    fn build_modes_for_config(
        cfg: &AgentProfileConfig,
        advisor_mode: Arc<AdvisorMode>,
        gate_catalog: &GateCatalog,
    ) -> Vec<Arc<dyn AgentMode>> {
        let mut modes: Vec<Arc<dyn AgentMode>> = vec![
            Arc::new(DefaultMode::from_running_config(cfg.running.clone())),
            Arc::new(CodingMode::new(&cfg.id, cfg.coding_mode.enabled)),
            Arc::new(GoalMode::new(20, 0)),
            Arc::new(MissionMode::new()),
            advisor_mode,
        ];
        for custom in &cfg.running.loop_config.custom_modes {
            if custom.enabled {
                if let Ok(cm) = CustomLoopMode::compile(custom.clone(), gate_catalog) {
                    modes.push(Arc::new(cm));
                }
            }
        }
        modes
    }

    /// Start background workspace services (markdown templates, cron, heartbeat, channels, MCP sync).
    pub async fn start(self: &Arc<Self>) -> Result<()> {
        let cfg = self.config_snapshot();
        for name in ["AGENTS.md", "SOUL.md", "PROFILE.md", "HEARTBEAT.md"] {
            let _ = ensure_workspace_md_file(&self.workspace_dir, &cfg.language, name);
        }

        // Wire CronManager with `self` as `JobDispatcher`
        {
            let mut cm_guard = self.cron_manager.write().await;
            if cm_guard.is_none() {
                let dispatcher: Arc<dyn JobDispatcher> = Arc::clone(self) as Arc<dyn JobDispatcher>;
                let cm = Arc::new(
                    CronManager::new(
                        Arc::clone(&self.jobs_repo) as Arc<dyn JobsRepository>,
                        dispatcher,
                        &self.agent_id,
                    )
                    .with_inbox((*self.inbox_store).clone()),
                );
                *cm_guard = Some(cm);
            }
            if !self.cron_start_paused.read().is_ok_and(|p| *p) {
                if let Some(ref cm) = *cm_guard {
                    cm.start().await?;
                }
            }
        }

        // Wire HeartbeatService
        {
            let hb_cfg = cfg
                .heartbeat
                .as_ref()
                .map(|h| HeartbeatConfig {
                    enabled: h.enabled,
                    every: h.every.clone(),
                    target: match h.target.trim().to_ascii_lowercase().as_str() {
                        "last" => HeartbeatTarget::Last,
                        "inbox" => HeartbeatTarget::Inbox,
                        _ => HeartbeatTarget::Main,
                    },
                    timeout_seconds: u64::from(h.timeout_seconds),
                    ..HeartbeatConfig::default()
                })
                .unwrap_or_default();
            let dispatcher: Arc<dyn JobDispatcher> = Arc::clone(self) as Arc<dyn JobDispatcher>;
            let hb = Arc::new(
                HeartbeatService::new(&self.workspace_dir, &self.agent_id, hb_cfg, dispatcher)
                    .with_inbox((*self.inbox_store).clone()),
            );
            *self.heartbeat_service.write().await = Some(hb);
        }

        let _ = self.channel_manager.start_all().await;
        let _ = self.sync_mcp_features().await;
        if let Ok(mut started) = self.started.write() {
            *started = true;
        }
        Ok(())
    }

    /// Gracefully stop active runs, cron, mail monitor, channels, ACP, imports, and flush usage.
    pub async fn stop(&self) -> Result<()> {
        self.task_tracker.stop_all_runs().await;

        if let Some(cm) = self.cron_manager.read().await.clone() {
            cm.stop().await;
        }
        if let Some(mm) = self.mail_monitor.read().await.clone() {
            mm.stop().await;
        }
        let _ = self.channel_manager.stop_all().await;
        let _ = self.acp_service.close_all_sessions().await;
        let _ = self
            .import_job_manager
            .shutdown(std::time::Duration::from_secs(2))
            .await;
        let _ = self.token_usage.buffer().flush_now();

        if let Ok(mut started) = self.started.write() {
            *started = false;
        }
        Ok(())
    }

    pub fn is_started(&self) -> bool {
        self.started.read().is_ok_and(|s| *s)
    }

    pub fn config_snapshot(&self) -> AgentProfileConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_else(|_| {
            AgentProfileConfig::new(
                &self.agent_id,
                &self.agent_id,
                self.workspace_dir.to_string_lossy(),
            )
        })
    }

    pub fn steer_store(&self) -> SteerStore<'_> {
        self.transcript_store.steers()
    }

    /// Inject a pre-built [`ChatModel`] (primarily for testing or headless mode).
    pub fn set_model(&self, model: Arc<dyn ChatModel>) {
        if let Ok(mut g) = self.override_model.write() {
            *g = Some(model);
        }
    }

    /// Clear any injected pre-built model so `ProviderManager` resolution is used.
    pub fn clear_model_override(&self) {
        if let Ok(mut g) = self.override_model.write() {
            *g = None;
        }
    }

    /// Wire an [`AgentToolBridge`] (typically `MultiAgentManager`) into the meta-agent tools
    /// registered inside `self.toolkit`.
    pub fn attach_agent_tool_bridge(&self, bridge: Arc<dyn AgentToolBridge>) {
        for name in BRIDGE_TOOL_NAMES {
            if let Some(existing) = self.toolkit.get(name) {
                let was_enabled = self.toolkit.is_enabled(name);
                let wrapper = Arc::new(AgentBridgeToolWrapper {
                    inner: existing,
                    bridge: Arc::clone(&bridge),
                    config_store: self.config_store.clone(),
                });
                self.toolkit.register(wrapper);
                self.toolkit.set_enabled(name, was_enabled);
            }
        }
    }

    /// Synchronize enabled MCP servers' tools into `self.toolkit`.
    pub async fn sync_mcp_features(&self) -> Result<Vec<String>> {
        let report = sync_mcp_tools_best_effort(&self.mcp_manager, &self.toolkit).await;
        Ok(report.registered)
    }

    /// Build a fully configured [`AgentRuntime`] reflecting live workspace state.
    pub fn build_runtime(&self) -> Arc<AgentRuntime> {
        let cfg = self.config_snapshot();
        let prompt_mgr = self
            .prompt_manager
            .read()
            .map(|p| p.clone())
            .unwrap_or_else(|_| PromptManager::with_defaults());
        let cm = self.context_manager.read().ok().map(|c| Arc::clone(&*c));
        let modes = self.modes.read().map(|m| m.clone()).unwrap_or_default();
        let lf = self.langfuse.read().ok().and_then(|l| l.clone());
        let mem = self.memory_store.read().ok().and_then(|m| m.clone());
        let override_model = self.override_model.read().ok().and_then(|m| m.clone());

        let mut rt = AgentRuntime::new(cfg, Arc::clone(&self.toolkit))
            .with_provider_manager(Arc::clone(&self.provider_manager))
            .with_stop_handler(Arc::clone(&self.stop_handler))
            .with_guard(Arc::clone(&self.guard_engine))
            .with_governor(Arc::clone(&self.resource_governor))
            .with_tool_calls(Arc::clone(&self.tool_call_tracker))
            .with_persistence(
                Some(Arc::clone(&self.transcript_store)),
                Some(Arc::clone(&self.event_store)),
                Some(Arc::clone(&self.token_usage)),
                Some(Arc::clone(&self.agent_stats)),
            )
            .with_langfuse(lf)
            .with_modes(modes);
        rt.prompt_builder = AgentPromptBuilder::new(prompt_mgr);
        if let Some(c) = cm {
            rt = rt.with_context_manager(c);
        }
        if let Some(m) = mem {
            rt = rt.with_memory_store(m);
        }
        if let Some(mdl) = override_model {
            rt = rt.with_model(mdl);
        }
        Arc::new(rt)
    }

    /// Stream an agent turn as SSE [`Event`]s while persisting chat/transcripts/usage
    /// and broadcasting frames through [`TaskTracker`].
    pub fn stream_query(
        &self,
        mut request: AgentRequest,
    ) -> Pin<Box<dyn Stream<Item = Result<Event>> + Send>> {
        let session_id = request
            .session_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        request.session_id = Some(session_id.clone());

        let user_id = request
            .user_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| session_id.clone());
        request.user_id = Some(user_id.clone());

        let channel = request
            .extra
            .get("channel")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_CHANNEL)
            .to_string();
        let ephemeral = request
            .extra
            .get("ephemeral")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let run_chat_id_override = request
            .extra
            .get("chat_id")
            .and_then(Value::as_str)
            .map(str::to_string);

        let runtime = self.build_runtime();
        let commands = Arc::clone(&self.commands);
        let command_bridge = Arc::clone(&self.command_bridge);
        let skill_manager = Arc::clone(&self.skill_manager);
        let chat_service = Arc::clone(&self.chat_service);
        let task_tracker = Arc::clone(&self.task_tracker);
        let cfg = self.config_snapshot();
        let workspace_dir = self.workspace_dir.clone();
        let agent_id = self.agent_id.clone();
        let override_model = self.override_model.read().ok().and_then(|m| m.clone());

        let (tx, rx) = mpsc::channel::<Result<Event>>(256);

        tokio::spawn(async move {
            // Ensure ChatSpec exists for non-ephemeral sessions
            let mut chat_spec: Option<ChatSpec> = None;
            if !ephemeral {
                if let Some(ref cid) = run_chat_id_override {
                    chat_spec = chat_service.get_chat(cid).await.ok().flatten();
                }
                if chat_spec.is_none() {
                    if let Ok(spec) = chat_service
                        .get_or_create_chat(
                            &session_id,
                            &user_id,
                            &channel,
                            None,
                            SessionSource::Chat,
                            None,
                            None,
                            None,
                        )
                        .await
                    {
                        chat_spec = Some(spec);
                    }
                }
            }
            let run_key = chat_spec
                .as_ref()
                .map(|c| c.id.clone())
                .or(run_chat_id_override)
                .unwrap_or_else(|| session_id.clone());

            let cancel = match task_tracker.begin_run(&run_key).await {
                Ok(tok) => tok,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            };

            let user_text = request
                .input
                .iter()
                .rev()
                .find(|m| m.role == Some(Role::User))
                .map(Message::text_content)
                .unwrap_or_default();

            // Dispatch slash commands with full Workspace SkillManager & CommandRuntimeHooks
            let cmd_outcome = if user_text.trim_start().starts_with('/') {
                let cmd_ctx = CommandContext::new(&workspace_dir)
                    .with_agent_id(&agent_id)
                    .with_session_id(&session_id)
                    .with_channel(&channel)
                    .with_skill_manager(skill_manager)
                    .with_runtime(command_bridge);
                let reg = commands.read().await;
                match reg.dispatch(&user_text, &cmd_ctx).await {
                    Ok(out) => out,
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        task_tracker.finish_run(&run_key).await;
                        return;
                    }
                }
            } else {
                CommandOutcome::PassThrough
            };

            match cmd_outcome {
                CommandOutcome::Reply { text, metadata: _ } => {
                    let turn_id = Uuid::new_v4().to_string();
                    let mut env = SseEnvelope::new(&session_id, &turn_id);
                    let mid = format!("msg_{}", Uuid::new_v4().simple());
                    let mut events = vec![
                        env.emit_created(),
                        env.emit_in_progress(),
                        env.emit_message_started(&mid, MessageType::Message, Role::Assistant),
                    ];
                    if !text.is_empty() {
                        events.push(env.emit_text_delta(&mid, &text, 0));
                    }
                    events.extend(env.emit_text_completed(&mid, MessageType::Message, &text, 0));
                    if let Some(done) = env.emit_completed() {
                        events.push(done);
                    }
                    for ev in events {
                        task_tracker.publish_event(&run_key, &ev).await;
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    task_tracker.finish_run(&run_key).await;
                    return;
                }
                CommandOutcome::RewritePrompt { text, .. } => {
                    if let Some(last_user) = request
                        .input
                        .iter_mut()
                        .rev()
                        .find(|m| m.role == Some(Role::User))
                    {
                        last_user.content = vec![ContentBlock::text(text)];
                    }
                }
                CommandOutcome::PassThrough => {}
            }

            // Execute ReAct runtime stream
            let mut agent_stream = runtime.execute_stream(request.clone(), cancel);
            while let Some(item) = agent_stream.next().await {
                match item {
                    Ok(AgentEvent::EnvelopeEvent(ev)) => {
                        task_tracker.publish_event(&run_key, &ev).await;
                        if tx.send(Ok(ev)).await.is_err() {
                            break;
                        }
                    }
                    Ok(AgentEvent::Error { code, message }) => {
                        let _ = tx
                            .send(Err(QwenPawError::ModelExecution(format!(
                                "{code}: {message}"
                            ))))
                            .await;
                        break;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                }
            }

            if let Some(ref spec) = chat_spec {
                let _ = chat_service.mark_chat_finished(&spec.id, Utc::now()).await;
                if spec.name == "New Chat" && !user_text.trim().is_empty() {
                    let model_ref = override_model.as_deref();
                    let _ = AutoTitleGenerator::generate_and_update_title_best_effort(
                        &chat_service,
                        &spec.id,
                        &user_text,
                        "New Chat",
                        model_ref,
                        &cfg.running.auto_title_config,
                    )
                    .await;
                }
            }

            task_tracker.finish_run(&run_key).await;
        });

        Box::pin(mpsc_stream(rx))
    }

    /// Execute an agent turn to completion and return all emitted [`Event`]s.
    pub async fn run_query(&self, request: AgentRequest) -> Result<Vec<Event>> {
        let mut stream = self.stream_query(request);
        let mut events = Vec::new();
        while let Some(item) = stream.next().await {
            events.push(item?);
        }
        Ok(events)
    }

    // ----- Workspace Configuration Introspection & Toggles -----

    pub async fn get_available_commands(&self) -> Vec<AvailableCommandInfo> {
        self.commands.read().await.available_commands()
    }

    pub fn get_system_prompt_files(&self) -> Vec<String> {
        let cfg = self.config_snapshot();
        list_system_prompt_files(Some(&cfg))
    }

    pub fn set_system_prompt_files(&self, files: Vec<String>) -> Result<Vec<String>> {
        let mut cfg = self
            .config
            .write()
            .map_err(|_| QwenPawError::AgentState("config lock poisoned".into()))?;
        cfg.system_prompt_files = files.clone();
        self.config_store
            .save_agent_config(&self.workspace_dir, &cfg)?;
        Ok(files)
    }

    pub fn get_coding_mode(&self) -> CodingModeState {
        let cfg = self.config_snapshot();
        CodingModeState {
            enabled: cfg.coding_mode.enabled,
            agent_id: self.agent_id.clone(),
        }
    }

    pub fn set_coding_mode(&self, enabled: bool) -> Result<CodingModeState> {
        let mut cfg = self
            .config
            .write()
            .map_err(|_| QwenPawError::AgentState("config lock poisoned".into()))?;
        cfg.coding_mode.enabled = enabled;
        self.config_store
            .save_agent_config(&self.workspace_dir, &cfg)?;
        if let Ok(mut modes_guard) = self.modes.write() {
            *modes_guard = Self::build_modes_for_config(
                &cfg,
                Arc::clone(&self.advisor_mode),
                &self.gate_catalog,
            );
        }
        Ok(CodingModeState {
            enabled,
            agent_id: self.agent_id.clone(),
        })
    }

    pub fn get_advisor_mode(&self) -> AdvisorModeState {
        let cfg = self.config_snapshot();
        let global_slot = self
            .provider_manager
            .active_models()
            .active_llm
            .map(|s| provider_slot_to_config(&s));
        AdvisorModeService::build_state(&cfg, global_slot.as_ref())
    }

    pub fn set_advisor_mode(&self, enabled: bool) -> Result<AdvisorModeState> {
        let mut cfg = self
            .config
            .write()
            .map_err(|_| QwenPawError::AgentState("config lock poisoned".into()))?;
        cfg.advisor_mode.enabled = enabled;
        self.config_store
            .save_agent_config(&self.workspace_dir, &cfg)?;
        let global_slot = self
            .provider_manager
            .active_models()
            .active_llm
            .map(|s| provider_slot_to_config(&s));
        Ok(AdvisorModeService::build_state(&cfg, global_slot.as_ref()))
    }

    pub fn get_loop_catalog(&self) -> Vec<LoopModeInfo> {
        let cfg = self.config_snapshot();
        build_loop_catalog(&cfg)
    }

    pub async fn get_loop_status(
        &self,
        chat_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<LoopModeStatus> {
        let cfg = self.config_snapshot();
        let mut resolved_session = session_id.map(str::to_string);
        let mut is_running = false;
        if let Some(cid) = chat_id {
            let chat = self
                .chat_service
                .get_chat(cid)
                .await?
                .ok_or_else(|| QwenPawError::NotFound(format!("Chat not found: {cid}")))?;
            resolved_session = Some(chat.session_id.clone());
            is_running = self.task_tracker.get_status(&chat.id).await == "running";
        }
        let Some(sid) = resolved_session else {
            return Ok(LoopModeStatus::default());
        };
        let mode_state = self
            .transcript_store
            .load_runtime_snapshot(&sid)?
            .and_then(|s| s.state.get("mode_state").cloned())
            .and_then(|v| serde_json::from_value::<ModeState>(v).ok())
            .unwrap_or_default();
        Ok(build_loop_status(&cfg, &mode_state, is_running))
    }

    pub fn apply_patch_chat_sync_guard(&self) -> &Arc<ChatService> {
        &self.chat_service
    }
}

// ---------------------------------------------------------------------------
// Trait Implementations on Workspace
// ---------------------------------------------------------------------------

#[async_trait]
impl ProcessHandler for Workspace {
    async fn process(&self, request: AgentRequest) -> Result<Vec<Event>> {
        self.run_query(request).await
    }
}

#[async_trait]
impl JobDispatcher for Workspace {
    async fn dispatch_job(
        &self,
        job: &CronJobSpec,
        _trigger: CronTriggerKind,
    ) -> Result<DispatchOutcome> {
        let prompt_text = job
            .text
            .clone()
            .or_else(|| {
                let raw = job.request.as_ref()?.input.as_ref()?;
                if let Some(s) = raw.as_str() {
                    return Some(s.to_string());
                }
                if let Ok(msgs) = serde_json::from_value::<Vec<Message>>(raw.clone()) {
                    return msgs.first().map(Message::text_content);
                }
                None
            })
            .unwrap_or_default();
        if prompt_text.trim().is_empty() {
            return Ok(DispatchOutcome::ok("empty cron prompt skipped"));
        }
        let session_id = format!(
            "cron:{}:{}",
            job.id.as_deref().unwrap_or("job"),
            Uuid::new_v4().simple()
        );
        let mut req = AgentRequest {
            input: vec![Message::user(prompt_text)],
            session_id: Some(session_id),
            user_id: Some(job.dispatch.target.user_id.clone()),
            ..AgentRequest::default()
        };
        req.extra
            .insert("channel".into(), json!(job.dispatch.channel));
        let events = self.run_query(req).await?;
        let summary = extract_assistant_text_from_events(&events);
        Ok(DispatchOutcome::ok(if summary.is_empty() {
            "cron completed"
        } else {
            &summary
        }))
    }

    async fn dispatch_heartbeat(
        &self,
        _agent_id: &str,
        query: &str,
        _target: &str,
        channel: Option<&str>,
        user_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<DispatchOutcome> {
        let mut req = AgentRequest {
            input: vec![Message::user(query)],
            session_id: Some(
                session_id
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("heartbeat:{}", Uuid::new_v4().simple())),
            ),
            user_id: Some(user_id.unwrap_or("main").to_string()),
            ..AgentRequest::default()
        };
        req.extra
            .insert("channel".into(), json!(channel.unwrap_or(DEFAULT_CHANNEL)));
        let events = self.run_query(req).await?;
        let summary = extract_assistant_text_from_events(&events);
        Ok(DispatchOutcome::ok(if summary.is_empty() {
            "HEARTBEAT_OK"
        } else {
            &summary
        }))
    }
}

#[async_trait]
impl AcpTurnExecutor for Workspace {
    async fn new_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult> {
        let record = AcpSessionRecord {
            user_id: cfg.user_id.clone(),
            project_dir: cfg.project_dir.clone(),
            cancel_token: None,
            model_override: None,
            mode: cfg.mode.clone(),
        };
        self.acp_sessions
            .write()
            .await
            .insert(cfg.session_id.clone(), record);

        let agent_cfg = self.config_snapshot();
        let active_slot = agent_cfg.active_model.or_else(|| {
            self.provider_manager
                .active_models()
                .active_llm
                .map(|s| provider_slot_to_config(&s))
        });
        let current_model_id = active_slot
            .as_ref()
            .filter(|s| !s.model.is_empty())
            .map(|s| format!("{}:{}", s.provider_id, s.model));
        let mut available_models = Vec::new();
        if let Some(ref cid) = current_model_id {
            available_models.push(AcpModelInfo {
                model_id: cid.clone(),
                name: cid.clone(),
                description: None,
            });
        }
        Ok(AcpNewSessionResult {
            session_id: cfg.session_id.clone(),
            available_models,
            current_model_id,
            meta: BTreeMap::new(),
        })
    }

    async fn load_session(&self, cfg: &AcpSessionConfig) -> Result<AcpNewSessionResult> {
        self.new_session(cfg).await
    }

    async fn prompt_stream(&self, req: AcpPromptRequest) -> Result<AcpEventStream> {
        let session_rec = {
            let mut guard = self.acp_sessions.write().await;
            let entry = guard.entry(req.session_id.clone()).or_default();
            entry.cancel_token = Some(req.cancel_token.clone());
            entry.clone()
        };

        let user_id = if session_rec.user_id.is_empty() {
            req.session_id.clone()
        } else {
            session_rec.user_id.clone()
        };
        let mut agent_req = req.to_agent_request(user_id);
        if session_rec.mode == crate::acp::MODE_BYPASS
            && !agent_req.extra.contains_key("_headless_tool_guard")
        {
            agent_req
                .extra
                .insert("_headless_tool_guard".to_string(), json!("false"));
        }
        if agent_req.project_dir_unset() {
            if let Some(ref pdir) = session_rec.project_dir {
                agent_req.extra.insert(
                    "project_dir".to_string(),
                    json!(pdir.to_string_lossy().as_ref()),
                );
            }
        }
        if let Some(slot) = req
            .model_slot_override
            .clone()
            .or(session_rec.model_override)
        {
            let mut meta = agent_req.metadata.unwrap_or_default();
            meta.insert("model_override".to_string(), json!(slot));
            agent_req.metadata = Some(meta);
        }

        let runtime = self.build_runtime();
        Ok(runtime.execute_stream(agent_req, req.cancel_token))
    }

    async fn cancel(&self, session_id: &str) -> Result<()> {
        if let Some(rec) = self.acp_sessions.read().await.get(session_id) {
            if let Some(ref tok) = rec.cancel_token {
                tok.cancel();
            }
        }
        let _ = self.task_tracker.stop_run(session_id).await;
        Ok(())
    }

    async fn set_model(&self, session_id: &str, model_id: &str) -> Result<()> {
        let slot = if let Some((pid, mid)) = model_id.split_once(':') {
            ModelSlotConfig {
                provider_id: pid.to_string(),
                model: mid.to_string(),
            }
        } else {
            let current_provider = self
                .config_snapshot()
                .active_model
                .map(|m| m.provider_id)
                .or_else(|| {
                    self.provider_manager
                        .active_models()
                        .active_llm
                        .map(|m| m.provider_id)
                })
                .unwrap_or_default();
            ModelSlotConfig {
                provider_id: current_provider,
                model: model_id.to_string(),
            }
        };
        let mut guard = self.acp_sessions.write().await;
        let rec = guard.entry(session_id.to_string()).or_default();
        rec.model_override = Some(slot);
        Ok(())
    }

    async fn available_commands(&self, _session_id: &str) -> Result<Vec<AvailableCommandInfo>> {
        Ok(self.get_available_commands().await)
    }

    async fn close_session(&self, session_id: &str) -> Result<()> {
        self.acp_sessions.write().await.remove(session_id);
        Ok(())
    }

    async fn set_config_option(
        &self,
        session_id: &str,
        config_id: &str,
        value: &Value,
    ) -> Result<()> {
        if config_id == crate::acp::MODE_CONFIG_ID {
            if let Some(mode) = value.as_str() {
                let mut guard = self.acp_sessions.write().await;
                let rec = guard.entry(session_id.to_string()).or_default();
                rec.mode = mode.to_string();
            }
        }
        Ok(())
    }

    fn approval_service(&self) -> Option<Arc<ApprovalService>> {
        Some(Arc::clone(&self.approval_service))
    }
}

trait AgentRequestExt {
    fn project_dir_unset(&self) -> bool;
}

impl AgentRequestExt for AgentRequest {
    fn project_dir_unset(&self) -> bool {
        !self.extra.contains_key("project_dir")
    }
}

/// Helper extracting concatenated assistant text from collected SSE [`Event`]s.
pub fn extract_assistant_text_from_events(events: &[Event]) -> String {
    let mut best = String::new();
    for ev in events {
        if ev.object.as_deref() == Some("message")
            && ev.status == Some(RunStatus::Completed)
            && ev.extra.get("role").and_then(Value::as_str) == Some("assistant")
        {
            if let Some(arr) = ev.extra.get("content").and_then(Value::as_array) {
                let mut parts = Vec::new();
                for block in arr {
                    if block.get("type").and_then(Value::as_str) == Some("text") {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            parts.push(t);
                        }
                    }
                }
                let joined = parts.join("\n").trim().to_string();
                if !joined.is_empty() {
                    best = joined;
                }
            }
        }
    }
    best
}

/// Utility helper updating `ChatUpdate` cleanly from workspace handlers.
pub async fn patch_chat_name(
    ws: &Workspace,
    chat_id: &str,
    name: impl Into<String>,
) -> Result<Option<ChatSpec>> {
    ws.chat_service
        .patch_chat(
            chat_id,
            ChatUpdate {
                name: Some(name.into()),
                pinned: None,
                group_id: None,
            },
        )
        .await
}

/// Ensure `MemoryStore` helper is exported cleanly when config updates reload memory backend.
pub fn reload_workspace_memory(ws: &Workspace) -> Result<bool> {
    let cfg = ws.config_snapshot();
    let store = build_memory_store(&cfg, &ws.workspace_dir)?;
    let is_some = store.is_some();
    if let Ok(mut guard) = ws.memory_store.write() {
        *guard = store;
    }
    Ok(is_some)
}

/// Helper converting `ModelSlotConfig` cleanly for workspace config updates.
pub fn normalize_workspace_model_slot(
    slot: &ModelSlotConfig,
) -> qwenpaw_providers::ModelSlotConfig {
    config_slot_to_provider(slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use qwenpaw_providers::{ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent};
    use qwenpaw_types::TokenUsageRecord;
    use tempfile::tempdir;

    struct EchoMockChatModel;

    #[async_trait]
    impl ChatModel for EchoMockChatModel {
        fn model_id(&self) -> &str {
            "mock-echo"
        }

        fn provider_id(&self) -> &str {
            "mock"
        }

        fn context_window(&self) -> u32 {
            16_384
        }

        async fn complete(&self, _request: ChatRequest) -> Result<ChatResponse> {
            Ok(ChatResponse {
                content: "mock reply".to_string(),
                ..ChatResponse::default()
            })
        }

        async fn stream(&self, _request: ChatRequest) -> Result<ChatStream> {
            let events: Vec<Result<StreamEvent>> = vec![
                Ok(StreamEvent::TextDelta("Hello from workspace!".to_string())),
                Ok(StreamEvent::Usage(TokenUsageRecord {
                    provider_id: "mock".to_string(),
                    model: "mock-echo".to_string(),
                    prompt_tokens: 10,
                    completion_tokens: 5,
                    call_count: 1,
                    ..TokenUsageRecord::default()
                })),
                Ok(StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                }),
            ];
            Ok(Box::pin(futures_util::stream::iter(events)))
        }
    }

    #[tokio::test]
    async fn workspace_lifecycle_commands_and_stream_query_work_end_to_end() {
        let tmp = tempdir().unwrap();
        let ws_dir = tmp.path().join("workspaces/default");
        let secret_dir = tmp.path().join("secret");
        let ws = Workspace::load_or_init("default", &ws_dir, tmp.path(), &secret_dir)
            .await
            .unwrap();
        ws.set_model(Arc::new(EchoMockChatModel));
        ws.start().await.unwrap();
        assert!(ws.is_started());
        assert!(ws_dir.join("AGENTS.md").is_file());
        assert!(ws_dir.join("HEARTBEAT.md").is_file());

        // Commands & prompt files
        let cmds = ws.get_available_commands().await;
        assert_eq!(cmds.len(), 37);
        assert_eq!(
            ws.get_system_prompt_files(),
            vec!["AGENTS.md", "SOUL.md", "PROFILE.md"]
        );
        ws.set_system_prompt_files(vec!["AGENTS.md".into(), "SOUL.md".into()])
            .unwrap();
        assert_eq!(ws.get_system_prompt_files(), vec!["AGENTS.md", "SOUL.md"]);

        // Run a real query through ProcessHandler
        let req = AgentRequest {
            input: vec![Message::user("hi there")],
            session_id: Some("sess-ws-1".into()),
            user_id: Some("u1".into()),
            ..AgentRequest::default()
        };
        let events = ws.process(req).await.unwrap();
        assert_eq!(
            extract_assistant_text_from_events(&events),
            "Hello from workspace!"
        );

        // Slash command (/version) short-circuits cleanly
        let ver_req = AgentRequest {
            input: vec![Message::user("/version")],
            session_id: Some("sess-ws-2".into()),
            user_id: Some("u1".into()),
            ..AgentRequest::default()
        };
        let ver_events = ws.run_query(ver_req).await.unwrap();
        assert!(extract_assistant_text_from_events(&ver_events).contains(QWENPAW_VERSION));

        // Status returns idle after run finishes
        let status = ws.task_tracker.get_global_status().await;
        assert_eq!(status.status, "idle");
        assert_eq!(status.running_task_count, 0);
        assert!(status.last_run_at.is_some());
        assert!(status.last_finish_at.is_some());

        ws.stop().await.unwrap();
        assert!(!ws.is_started());
    }

    #[tokio::test]
    async fn task_tracker_replay_broadcast_and_background_tasks_work() {
        let tracker = Arc::new(TaskTracker::new());
        let cancel = tracker.begin_run("chat-1").await.unwrap();
        assert_eq!(tracker.get_status("chat-1").await, "running");

        let ev = Event {
            object: Some("response".to_string()),
            status: Some(RunStatus::Created),
            data: None,
            extra: BTreeMap::new(),
        };
        tracker.publish_event("chat-1", &ev).await;

        let mut sub = tracker.subscribe("chat-1").await.unwrap();
        let first = sub.next().await.unwrap();
        assert!(first.contains("\"status\":\"created\""));
        let marker = sub.next().await.unwrap();
        assert_eq!(marker, REPLAY_END_SSE);

        assert!(tracker.stop_run("chat-1").await);
        assert!(cancel.is_cancelled());
        tracker.finish_run("chat-1").await;
        assert_eq!(tracker.get_status("chat-1").await, "idle");

        let tid = tracker.submit_task("default", "worker", "sess-bg", |_tok| async {
            Ok(json!({"ok": true}))
        });
        let mut view = tracker.get_task(&tid).unwrap();
        for _ in 0..200 {
            if view.status != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            view = tracker.get_task(&tid).unwrap();
        }
        assert_eq!(view.status, "completed");
        assert_eq!(view.result, Some(json!({"ok": true})));
    }
}
