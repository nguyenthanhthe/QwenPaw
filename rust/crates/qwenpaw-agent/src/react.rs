//! `QwenPawAgent` (`ReactAgent`) ReAct execution loop, 8-phase `AgentRuntime`
//! lifecycle, `ModelFactory` + `RoutingChatModel`, schema-guided tool-call
//! coercion, SSE `Event` envelope state machine, `SteerControl`, and
//! transcript/usage/stats persistence.
//!
//! Mirrors `src/qwenpaw/agents/{react_agent,model_factory,routing_chat_model}.py`
//! and `src/qwenpaw/runtime/{runtime,envelope,executor,steer,tool_guard}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use futures_core::Stream;
use futures_util::StreamExt;
use qwenpaw_config::{AgentProfileConfig, LlmRoutingConfig, ModelSlotConfig};
use qwenpaw_hub::{LangfuseExporter, TraceObservation};
use qwenpaw_memory::MemoryStore;
use qwenpaw_providers::{
    extract_thinking_from_text, parse_tool_calls_from_text, text_contains_think_tag,
    text_contains_tool_call_tag, ChatModel, ChatRequest, ChatResponse, ChatStream,
    FallbackChatModel, ProviderManager, RateLimitConfig, RateLimitedChatModel, RetryChatModel,
    RetryPolicy, StreamEvent, ThinkingControl, ThinkingLevel, ToolDef,
};
use qwenpaw_security::{
    format_findings_summary, ApprovalDecision, GovernanceAction, ResourceGovernor, ToolCallSpec,
    ToolExecutionLevel, ToolGuardEngine, ToolGuardResult, TOOL_GUARD_DENIED_MARK,
};
use qwenpaw_storage::{
    AgentStatsStore, ConversationEventStore, NewEvent, SteerEntry, SteerStatus, TokenUsageManager,
    TranscriptStore, TurnStatus,
};
use qwenpaw_tools::{ToolCallTracker, ToolContext, ToolOutput, Toolkit};
use qwenpaw_types::constants::{
    LOOP_CONTINUATION_MESSAGE_TAG, QWENPAW_CLIENT_MESSAGE_ID_KEY, QWENPAW_MESSAGE_TAG_KEY,
};
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::{
    AgentRequest, AgentResponse, ContentBlock, DataContent, Event, FunctionCall,
    FunctionCallOutput, Message, MessageType, QwenPawError, Result, Role, RunStatus,
    RuntimeSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::chat_service::{session_model_from_meta, session_thinking_from_meta};
use crate::commands::{CommandContext, CommandOutcome, SlashCommandRegistry};
use crate::prompt::AgentPromptBuilder;
use crate::types::{
    config_slot_to_provider, provider_slot_to_config, AgentEvent, AgentMode, ContextManager,
    ModeState, PromptContext, StopAction, StopGateContext, StopHandler, StopVerdict,
    ToolCallObservation,
};

const NO_RETRY_INSTRUCTION: &str = "\n\n⚠️ **System instruction**: this denial is final for the current request. Do not retry this tool with similar parameters. Reply to the user explaining why the action could not be completed and, if appropriate, ask them how they want to proceed.";

// ---------------------------------------------------------------------------
// Model Resolution, RoutingChatModel & ModelFactory
// ---------------------------------------------------------------------------

/// Result of resolving which `(provider_id, model)` slot an agent turn uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelResolution {
    pub slot: ModelSlotConfig,
    /// `"override"`, `"session"`, `"agent"`, or `"global"`.
    pub source: String,
}

/// `ChatModel` router selecting between `local` and `cloud` endpoints according to
/// [`LlmRoutingConfig`] (`local_first` / `cloud_first`).
pub struct RoutingChatModel {
    local: Option<Arc<dyn ChatModel>>,
    cloud: Option<Arc<dyn ChatModel>>,
    routing: LlmRoutingConfig,
}

impl RoutingChatModel {
    pub fn new(
        local: Option<Arc<dyn ChatModel>>,
        cloud: Option<Arc<dyn ChatModel>>,
        routing: LlmRoutingConfig,
    ) -> Result<Self> {
        if local.is_none() && cloud.is_none() {
            return Err(QwenPawError::Provider(
                "RoutingChatModel requires at least one configured local or cloud endpoint"
                    .to_string(),
            ));
        }
        Ok(Self {
            local,
            cloud,
            routing,
        })
    }

    /// Return `("local" | "cloud", &Arc<dyn ChatModel>)` chosen by the configured policy.
    pub fn select_route(&self) -> (&'static str, &Arc<dyn ChatModel>) {
        if self.routing.mode.eq_ignore_ascii_case("cloud_first") {
            if let Some(ref c) = self.cloud {
                return ("cloud", c);
            }
            if let Some(ref l) = self.local {
                return ("local", l);
            }
        }
        if let Some(ref l) = self.local {
            return ("local", l);
        }
        let c = self
            .cloud
            .as_ref()
            .expect("RoutingChatModel invariant guarantees one endpoint");
        ("cloud", c)
    }

    pub fn active_route_name(&self) -> &'static str {
        self.select_route().0
    }
}

#[async_trait]
impl ChatModel for RoutingChatModel {
    fn model_id(&self) -> &str {
        self.select_route().1.model_id()
    }

    fn provider_id(&self) -> &str {
        self.select_route().1.provider_id()
    }

    fn context_window(&self) -> u32 {
        self.select_route().1.context_window()
    }

    async fn complete(&self, request: ChatRequest) -> Result<ChatResponse> {
        self.select_route().1.complete(request).await
    }

    async fn stream(&self, request: ChatRequest) -> Result<ChatStream> {
        self.select_route().1.stream(request).await
    }
}

/// Factory resolving `model_override > session_model > agent.active_model > global active_llm`
/// and building `RateLimitedChatModel -> RetryChatModel -> FallbackChatModel` chains.
#[derive(Debug, Default, Clone, Copy)]
pub struct ModelFactory;

impl ModelFactory {
    fn is_configured_slot(slot: &ModelSlotConfig) -> bool {
        !slot.provider_id.trim().is_empty() && !slot.model.trim().is_empty()
    }

    /// Resolve the winning [`ModelSlotConfig`] and provenance source.
    pub fn resolve_slot(
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
        model_override: Option<&ModelSlotConfig>,
        session_model: Option<&ModelSlotConfig>,
    ) -> Result<ModelResolution> {
        if let Some(ov) = model_override.filter(|s| Self::is_configured_slot(s)) {
            return Ok(ModelResolution {
                slot: ov.clone(),
                source: "override".to_string(),
            });
        }
        if let Some(sess) = session_model.filter(|s| Self::is_configured_slot(s)) {
            return Ok(ModelResolution {
                slot: sess.clone(),
                source: "session".to_string(),
            });
        }
        if let Some(agent_slot) = agent_config
            .active_model
            .as_ref()
            .filter(|s| Self::is_configured_slot(s))
        {
            return Ok(ModelResolution {
                slot: agent_slot.clone(),
                source: "agent".to_string(),
            });
        }
        if let Some(global) = provider_mgr
            .active_models()
            .active_llm
            .filter(|s| s.is_configured())
        {
            return Ok(ModelResolution {
                slot: provider_slot_to_config(&global),
                source: "global".to_string(),
            });
        }
        Err(QwenPawError::Provider(
            "No active model configured".to_string(),
        ))
    }

    /// Wrap a base `ChatModel` in `RateLimitedChatModel` -> `RetryChatModel`
    /// configured from `agent_config.running`.
    pub fn wrap_with_resilience(
        base: Arc<dyn ChatModel>,
        agent_config: &AgentProfileConfig,
    ) -> Arc<dyn ChatModel> {
        let running = &agent_config.running;
        let rl_cfg = RateLimitConfig {
            max_concurrent: running.llm_max_concurrent.max(1) as usize,
            max_qpm: running.llm_max_qpm,
            default_pause: Duration::from_secs_f64(running.llm_rate_limit_pause.max(0.1)),
            max_pause: Duration::from_secs(60),
            acquire_timeout: Duration::from_secs_f64(running.llm_acquire_timeout.max(1.0)),
        };
        let rate_limited: Arc<dyn ChatModel> =
            Arc::new(RateLimitedChatModel::with_config(base, rl_cfg));

        let retry_policy = RetryPolicy {
            max_retries: if running.llm_retry_enabled {
                running.llm_max_retries
            } else {
                0
            },
            backoff_base: Duration::from_secs_f64(running.llm_backoff_base.max(0.0)),
            backoff_cap: Duration::from_secs_f64(running.llm_backoff_cap.max(0.0)),
            max_jitter: Duration::from_secs_f64(running.llm_rate_limit_jitter.max(0.0)),
        };
        Arc::new(RetryChatModel::new(rate_limited, retry_policy))
    }

    /// Wrap `primary` and `fallbacks` in `RateLimitedChatModel -> RetryChatModel -> FallbackChatModel`.
    pub fn build_with_fallbacks(
        primary: Arc<dyn ChatModel>,
        fallbacks: Vec<Arc<dyn ChatModel>>,
        agent_config: &AgentProfileConfig,
    ) -> Result<Arc<dyn ChatModel>> {
        let wrapped_primary = Self::wrap_with_resilience(primary, agent_config);
        if !agent_config.fallback_policy.enabled || fallbacks.is_empty() {
            return Ok(wrapped_primary);
        }
        let mut chain = Vec::with_capacity(1 + fallbacks.len());
        chain.push(wrapped_primary);
        for fb in fallbacks {
            chain.push(Self::wrap_with_resilience(fb, agent_config));
        }
        Ok(Arc::new(FallbackChatModel::new(chain)?))
    }

    /// Build and wrap one concrete [`ModelSlotConfig`] through `ProviderManager`.
    pub fn build_slot(
        slot: &ModelSlotConfig,
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
    ) -> Result<Arc<dyn ChatModel>> {
        let Some(provider) = provider_mgr.get_provider(&slot.provider_id) else {
            return Err(QwenPawError::Provider(format!(
                "Provider '{}' not found.",
                slot.provider_id
            )));
        };
        if !provider.enabled {
            return Err(QwenPawError::Provider("Provider is disabled".to_string()));
        }
        let base = provider_mgr.build_chat_model(&config_slot_to_provider(slot))?;
        Ok(Self::wrap_with_resilience(base, agent_config))
    }

    /// Build the full `ChatModel` stack for an agent turn, respecting `LlmRoutingConfig`
    /// (`local_first` / `cloud_first`) and `fallback_models`.
    pub fn build(
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
        model_override: Option<&ModelSlotConfig>,
        session_model: Option<&ModelSlotConfig>,
    ) -> Result<Arc<dyn ChatModel>> {
        if agent_config.llm_routing.enabled && model_override.is_none() {
            let routing = &agent_config.llm_routing;
            let local = Self::is_configured_slot(&routing.local)
                .then(|| Self::build_slot(&routing.local, agent_config, provider_mgr))
                .transpose()?;
            let cloud = routing
                .cloud
                .as_ref()
                .filter(|s| Self::is_configured_slot(s))
                .map(|s| Self::build_slot(s, agent_config, provider_mgr))
                .transpose()?
                .or_else(|| {
                    Self::resolve_slot(agent_config, provider_mgr, None, session_model)
                        .ok()
                        .and_then(|res| {
                            Self::build_slot(&res.slot, agent_config, provider_mgr).ok()
                        })
                });
            if local.is_some() || cloud.is_some() {
                return Ok(Arc::new(RoutingChatModel::new(
                    local,
                    cloud,
                    routing.clone(),
                )?));
            }
        }

        let resolved =
            Self::resolve_slot(agent_config, provider_mgr, model_override, session_model)?;
        let primary = Self::build_slot(&resolved.slot, agent_config, provider_mgr)?;

        if !agent_config.fallback_policy.enabled
            || model_override.is_some()
            || agent_config.fallback_models.is_empty()
        {
            return Ok(primary);
        }

        let free_only = agent_config.fallback_policy.target_scope == "free_only";
        let mut seen = HashSet::new();
        seen.insert((
            resolved.slot.provider_id.clone(),
            resolved.slot.model.clone(),
        ));

        let mut chain = vec![primary];
        for fb_slot in &agent_config.fallback_models {
            if !Self::is_configured_slot(fb_slot) {
                continue;
            }
            let key = (fb_slot.provider_id.clone(), fb_slot.model.clone());
            if !seen.insert(key) {
                continue;
            }
            let Some(provider) = provider_mgr.get_provider(&fb_slot.provider_id) else {
                continue;
            };
            if !provider.enabled {
                continue;
            }
            let Some(card) = provider.find_model(&fb_slot.model) else {
                continue;
            };
            if free_only && !card.is_free {
                continue;
            }
            if let Ok(fb_model) = Self::build_slot(fb_slot, agent_config, provider_mgr) {
                chain.push(fb_model);
            }
        }

        if chain.len() > 1 {
            Ok(Arc::new(FallbackChatModel::new(chain)?))
        } else {
            Ok(chain.into_iter().next().expect("primary model present"))
        }
    }
}

// ---------------------------------------------------------------------------
// Schema-Guided Tool Argument Coercion (`agents/utils/tool_call_coerce.py`)
// ---------------------------------------------------------------------------

fn json_types_of(value: &Value) -> &'static [&'static str] {
    match value {
        Value::Null => &["null"],
        Value::Bool(_) => &["boolean"],
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0) {
                &["integer", "number"]
            } else {
                &["number"]
            }
        }
        Value::String(_) => &["string"],
        Value::Array(_) => &["array"],
        Value::Object(_) => &["object"],
    }
}

fn schema_accepts(value: &Value, schema: Option<&Value>) -> bool {
    let Some(schema_val) = schema else {
        return true;
    };
    if let Some(b) = schema_val.as_bool() {
        return b;
    }
    let Some(obj) = schema_val.as_object() else {
        return true;
    };
    if let Some(declared) = obj.get("type") {
        let types = json_types_of(value);
        match declared {
            Value::String(s) => return types.contains(&s.as_str()),
            Value::Array(arr) => {
                return arr
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| types.contains(&t));
            }
            _ => {}
        }
    }
    for combinator in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(combinator).and_then(Value::as_array) {
            if !branches.is_empty() {
                return branches.iter().any(|s| schema_accepts(value, Some(s)));
            }
        }
    }
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        if !all_of.is_empty() {
            return all_of.iter().all(|s| schema_accepts(value, Some(s)));
        }
    }
    true
}

fn schema_permits_string(schema: Option<&Value>) -> bool {
    let Some(obj) = schema.and_then(Value::as_object) else {
        return false;
    };
    match obj.get("type") {
        Some(Value::String(s)) if s == "string" => return true,
        Some(Value::Array(arr)) if arr.iter().any(|v| v.as_str() == Some("string")) => {
            return true;
        }
        _ => {}
    }
    for combinator in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(combinator).and_then(Value::as_array) {
            if !branches.is_empty() {
                return branches.iter().any(|s| schema_permits_string(Some(s)));
            }
        }
    }
    false
}

/// Coerce unquoted numeric/boolean fields declared as `type: string` in `schema`
/// to their JSON literal string representation, leaving valid types untouched.
pub fn coerce_tool_arguments(value: Value, schema: Option<&Value>) -> (Value, bool) {
    match value {
        Value::Object(map) => {
            let props = schema
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object);
            let mut out = Map::with_capacity(map.len());
            let mut changed = false;
            for (k, v) in map {
                let child_schema = props.and_then(|p| p.get(&k));
                let (new_v, child_changed) = coerce_tool_arguments(v, child_schema);
                out.insert(k, new_v);
                changed |= child_changed;
            }
            (Value::Object(out), changed)
        }
        Value::Array(arr) => {
            let items_schema = schema.and_then(|s| s.get("items"));
            let mut out = Vec::with_capacity(arr.len());
            let mut changed = false;
            for item in arr {
                let (new_item, item_changed) = coerce_tool_arguments(item, items_schema);
                out.push(new_item);
                changed |= item_changed;
            }
            (Value::Array(out), changed)
        }
        Value::Number(ref n) => {
            if !schema_accepts(&value, schema) && schema_permits_string(schema) {
                (Value::String(n.to_string()), true)
            } else {
                (value, false)
            }
        }
        Value::Bool(b) => {
            if !schema_accepts(&value, schema) && schema_permits_string(schema) {
                (
                    Value::String(if b { "true" } else { "false" }.to_string()),
                    true,
                )
            } else {
                (value, false)
            }
        }
        other => (other, false),
    }
}

/// Parse a raw JSON arguments string and coerce string-typed schema fields.
pub fn parse_and_coerce_arguments(
    raw: &str,
    schema: Option<&Value>,
) -> std::result::Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let parsed: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON arguments: {e}"))?;
    let obj_value = match parsed {
        Value::String(inner) => serde_json::from_str::<Value>(inner.trim())
            .map_err(|e| format!("Invalid nested JSON arguments: {e}"))?,
        other => other,
    };
    let (coerced, _) = coerce_tool_arguments(obj_value, schema);
    Ok(coerced)
}

// ---------------------------------------------------------------------------
// 8-Phase Lifecycle (`runtime/phases.py` + `hooks.py`)
// ---------------------------------------------------------------------------

/// Fixed and hookable steps of a single `AgentRuntime` turn execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    PreDispatch,
    SlashDispatch,
    PostDispatch,
    PreAgentBuild,
    AgentBuild,
    PostAgentBuild,
    PreExecute,
    Execute,
    PostResponse,
    OnError,
    Finally,
}

/// Control decision returned by a [`RuntimeHook`].
#[derive(Debug, Clone, PartialEq)]
pub enum HookAction {
    Continue,
    ShortCircuit(Message),
    SkipAgent,
}

/// Shared mutable per-turn context threaded across all 8 runtime phases.
pub struct RuntimeHookContext {
    pub request: AgentRequest,
    pub agent_id: String,
    pub session_id: String,
    pub root_session_id: String,
    pub user_id: String,
    pub channel: String,
    pub workspace_dir: PathBuf,
    pub turn_id: String,
    pub agent_config: AgentProfileConfig,
    pub input_messages: Vec<Message>,
    pub output_messages: Vec<Message>,
    pub context_injections: Vec<(i32, String)>,
    pub mode_state: ModeState,
    pub agent: Option<Arc<ReactAgent>>,
    pub error: Option<String>,
    pub cancelled: bool,
    pub phases_executed: Vec<RuntimePhase>,
    pub extras: BTreeMap<String, Value>,
}

impl RuntimeHookContext {
    pub fn inject_context(&mut self, content: impl Into<String>, priority: i32) {
        let text = content.into();
        if !text.trim().is_empty() {
            self.context_injections.push((priority, text));
        }
    }
}

/// Lifecycle hook executed during a specific [`RuntimePhase`].
#[async_trait]
pub trait RuntimeHook: Send + Sync {
    fn name(&self) -> &str;

    fn phase(&self) -> RuntimePhase;

    fn priority(&self) -> i32 {
        100
    }

    async fn run(&self, ctx: &mut RuntimeHookContext) -> Result<HookAction>;
}

/// Per-runtime hook registry ordered by `(priority, registration_index)` per phase.
#[derive(Default, Clone)]
pub struct RuntimeHookRegistry {
    hooks: Arc<std::sync::RwLock<Vec<Arc<dyn RuntimeHook>>>>,
}

impl std::fmt::Debug for RuntimeHookRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeHookRegistry").finish()
    }
}

impl RuntimeHookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, hook: Arc<dyn RuntimeHook>) {
        if let Ok(mut guard) = self.hooks.write() {
            guard.push(hook);
        }
    }

    pub fn unregister(&self, name: &str) -> bool {
        let Ok(mut guard) = self.hooks.write() else {
            return false;
        };
        let before = guard.len();
        guard.retain(|h| h.name() != name);
        guard.len() < before
    }

    pub fn hooks_for(&self, phase: RuntimePhase) -> Vec<Arc<dyn RuntimeHook>> {
        let Ok(guard) = self.hooks.read() else {
            return Vec::new();
        };
        let mut indexed: Vec<(i32, usize, Arc<dyn RuntimeHook>)> = guard
            .iter()
            .enumerate()
            .filter(|(_, h)| h.phase() == phase)
            .map(|(idx, h)| (h.priority(), idx, Arc::clone(h)))
            .collect();
        indexed.sort_by_key(|(prio, idx, _)| (*prio, *idx));
        indexed.into_iter().map(|(_, _, h)| h).collect()
    }

    pub async fn run_phase(
        &self,
        phase: RuntimePhase,
        ctx: &mut RuntimeHookContext,
    ) -> Result<HookAction> {
        ctx.phases_executed.push(phase);
        let hooks = self.hooks_for(phase);
        let mut final_action = HookAction::Continue;
        for hook in hooks {
            match hook.run(ctx).await? {
                HookAction::Continue => {}
                HookAction::SkipAgent => {
                    final_action = HookAction::SkipAgent;
                }
                HookAction::ShortCircuit(msg) => {
                    return Ok(HookAction::ShortCircuit(msg));
                }
            }
        }
        Ok(final_action)
    }
}

// ---------------------------------------------------------------------------
// SSE Envelope State Machine (`runtime/envelope.py`)
// ---------------------------------------------------------------------------

fn gen_response_id() -> String {
    format!("response_{}", Uuid::new_v4().simple())
}

fn gen_msg_id() -> String {
    format!("msg_{}", Uuid::new_v4().simple())
}

/// Stateful SSE envelope emitter maintaining monotonic `sequence_number`s,
/// `response_*` and `msg_*` IDs, and `Created -> InProgress -> Completed/Cancelled/Failed`
/// status transitions.
pub struct SseEnvelope {
    pub response_id: String,
    pub session_id: String,
    pub turn_id: String,
    pub created_at: String,
    seq: AtomicU64,
    output: Vec<Message>,
    usage: Option<TokenUsageRecord>,
    finalized: bool,
}

impl SseEnvelope {
    pub fn new(session_id: impl Into<String>, turn_id: impl Into<String>) -> Self {
        Self {
            response_id: gen_response_id(),
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            created_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            seq: AtomicU64::new(0),
            output: Vec::new(),
            usage: None,
            finalized: false,
        }
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn last_seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }

    pub fn record_usage(&mut self, usage: &TokenUsageRecord) {
        self.usage = Some(usage.clone());
    }

    pub fn output(&self) -> &[Message] {
        &self.output
    }

    fn response_event(
        &self,
        status: RunStatus,
        completed_at: Option<&str>,
        error: Option<(&str, &str)>,
    ) -> Event {
        let mut extra = BTreeMap::new();
        extra.insert("id".to_string(), json!(self.response_id));
        extra.insert("session_id".to_string(), json!(self.session_id));
        extra.insert("created_at".to_string(), json!(self.created_at));
        extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        extra.insert("output".to_string(), json!(self.output));
        extra.insert("metadata".to_string(), json!({ "turn_id": self.turn_id }));
        if let Some(done_at) = completed_at {
            extra.insert("completed_at".to_string(), json!(done_at));
        }
        if let Some(ref u) = self.usage {
            extra.insert(
                "usage".to_string(),
                json!({
                    "input_tokens": u.prompt_tokens,
                    "output_tokens": u.completion_tokens,
                    "cache_read_tokens": u.cache_read_tokens,
                    "cache_write_tokens": u.cache_write_tokens,
                }),
            );
        }
        if let Some((code, msg)) = error {
            extra.insert("error".to_string(), json!({ "code": code, "message": msg }));
        }
        Event {
            object: Some("response".to_string()),
            status: Some(status),
            data: None,
            extra,
        }
    }

    pub fn emit_created(&self) -> Event {
        self.response_event(RunStatus::Created, None, None)
    }

    pub fn emit_in_progress(&self) -> Event {
        self.response_event(RunStatus::InProgress, None, None)
    }

    pub fn emit_message_started(&self, msg_id: &str, msg_type: MessageType, role: Role) -> Event {
        let mut extra = BTreeMap::new();
        extra.insert("id".to_string(), json!(msg_id));
        extra.insert("type".to_string(), json!(msg_type));
        extra.insert("role".to_string(), json!(role));
        extra.insert("name".to_string(), json!("assistant"));
        extra.insert("content".to_string(), json!([]));
        extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        Event {
            object: Some("message".to_string()),
            status: Some(RunStatus::InProgress),
            data: None,
            extra,
        }
    }

    pub fn emit_text_delta(&self, msg_id: &str, delta: &str, index: usize) -> Event {
        let mut extra = BTreeMap::new();
        extra.insert("type".to_string(), json!("text"));
        extra.insert("text".to_string(), json!(delta));
        extra.insert("delta".to_string(), json!(true));
        extra.insert("index".to_string(), json!(index));
        extra.insert("msg_id".to_string(), json!(msg_id));
        extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        Event {
            object: Some("content".to_string()),
            status: Some(RunStatus::InProgress),
            data: None,
            extra,
        }
    }

    pub fn emit_text_completed(
        &mut self,
        msg_id: &str,
        msg_type: MessageType,
        full_text: &str,
        index: usize,
    ) -> Vec<Event> {
        let mut content_extra = BTreeMap::new();
        content_extra.insert("type".to_string(), json!("text"));
        content_extra.insert("text".to_string(), json!(full_text));
        content_extra.insert("delta".to_string(), json!(false));
        content_extra.insert("index".to_string(), json!(index));
        content_extra.insert("msg_id".to_string(), json!(msg_id));
        content_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let content_ev = Event {
            object: Some("content".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: content_extra,
        };

        let mut msg = Message::assistant(full_text);
        msg.id = msg_id.to_string();
        msg.r#type = msg_type;
        msg.status = RunStatus::Completed;
        msg.extra.insert("name".to_string(), json!("assistant"));
        self.output.push(msg.clone());

        let mut msg_extra = BTreeMap::new();
        msg_extra.insert("id".to_string(), json!(msg_id));
        msg_extra.insert("type".to_string(), json!(msg.r#type));
        msg_extra.insert("role".to_string(), json!(Role::Assistant));
        msg_extra.insert("name".to_string(), json!("assistant"));
        msg_extra.insert("content".to_string(), json!(msg.content));
        msg_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let msg_ev = Event {
            object: Some("message".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: msg_extra,
        };
        vec![content_ev, msg_ev]
    }

    pub fn emit_tool_call(&mut self, call_id: &str, name: &str, arguments: &str) -> Vec<Event> {
        let msg_id = gen_msg_id();
        let fc = FunctionCall {
            call_id: Some(call_id.to_string()),
            name: Some(name.to_string()),
            arguments: Some(arguments.to_string()),
            extra: BTreeMap::new(),
        };
        let fc_val = serde_json::to_value(&fc).unwrap_or_else(|_| json!({}));

        let start_msg =
            self.emit_message_started(&msg_id, MessageType::PluginCall, Role::Assistant);

        let mut data_extra = BTreeMap::new();
        data_extra.insert("type".to_string(), json!("data"));
        data_extra.insert("data".to_string(), fc_val.clone());
        data_extra.insert("delta".to_string(), json!(false));
        data_extra.insert("index".to_string(), json!(0));
        data_extra.insert("msg_id".to_string(), json!(msg_id));
        data_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let data_ev = Event {
            object: Some("content".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: data_extra,
        };

        let mut msg = Message {
            id: msg_id.clone(),
            r#type: MessageType::PluginCall,
            role: Some(Role::Assistant),
            content: vec![ContentBlock::Data(DataContent::new(fc_val))],
            status: RunStatus::Completed,
            metadata: None,
            extra: BTreeMap::new(),
        };
        msg.extra.insert("name".to_string(), json!("assistant"));
        self.output.push(msg.clone());

        let mut end_extra = BTreeMap::new();
        end_extra.insert("id".to_string(), json!(msg_id));
        end_extra.insert("type".to_string(), json!(MessageType::PluginCall));
        end_extra.insert("role".to_string(), json!(Role::Assistant));
        end_extra.insert("name".to_string(), json!("assistant"));
        end_extra.insert("content".to_string(), json!(msg.content));
        end_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let end_msg = Event {
            object: Some("message".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: end_extra,
        };
        vec![start_msg, data_ev, end_msg]
    }

    pub fn emit_tool_result(
        &mut self,
        call_id: &str,
        name: &str,
        output: &str,
        is_error: bool,
    ) -> Vec<Event> {
        let msg_id = gen_msg_id();
        let mut fco = FunctionCallOutput {
            call_id: Some(call_id.to_string()),
            name: Some(name.to_string()),
            output: Some(output.to_string()),
            extra: BTreeMap::new(),
        };
        fco.extra.insert(
            "state".to_string(),
            json!(if is_error { "error" } else { "completed" }),
        );
        let fco_val = serde_json::to_value(&fco).unwrap_or_else(|_| json!({}));

        let start_msg =
            self.emit_message_started(&msg_id, MessageType::PluginCallOutput, Role::Tool);

        let mut data_extra = BTreeMap::new();
        data_extra.insert("type".to_string(), json!("data"));
        data_extra.insert("data".to_string(), fco_val.clone());
        data_extra.insert("delta".to_string(), json!(false));
        data_extra.insert("index".to_string(), json!(0));
        data_extra.insert("msg_id".to_string(), json!(msg_id));
        data_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let data_ev = Event {
            object: Some("content".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: data_extra,
        };

        let mut msg = Message {
            id: msg_id.clone(),
            r#type: MessageType::PluginCallOutput,
            role: Some(Role::Tool),
            content: vec![ContentBlock::Data(DataContent::new(fco_val))],
            status: RunStatus::Completed,
            metadata: None,
            extra: BTreeMap::new(),
        };
        msg.extra.insert("name".to_string(), json!("assistant"));
        self.output.push(msg.clone());

        let mut end_extra = BTreeMap::new();
        end_extra.insert("id".to_string(), json!(msg_id));
        end_extra.insert("type".to_string(), json!(MessageType::PluginCallOutput));
        end_extra.insert("role".to_string(), json!(Role::Tool));
        end_extra.insert("name".to_string(), json!("assistant"));
        end_extra.insert("content".to_string(), json!(msg.content));
        end_extra.insert("sequence_number".to_string(), json!(self.next_seq()));
        let end_msg = Event {
            object: Some("message".to_string()),
            status: Some(RunStatus::Completed),
            data: None,
            extra: end_extra,
        };
        vec![start_msg, data_ev, end_msg]
    }

    pub fn emit_completed(&mut self) -> Option<Event> {
        if self.finalized {
            return None;
        }
        self.finalized = true;
        let done_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        Some(self.response_event(RunStatus::Completed, Some(&done_at), None))
    }

    pub fn emit_cancelled(&mut self) -> Option<Event> {
        if self.finalized {
            return None;
        }
        self.finalized = true;
        let done_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        Some(self.response_event(RunStatus::Cancelled, Some(&done_at), None))
    }

    pub fn emit_failed(&mut self, code: &str, message: &str) -> Option<Event> {
        if self.finalized {
            return None;
        }
        self.finalized = true;
        let done_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        Some(self.response_event(RunStatus::Failed, Some(&done_at), Some((code, message))))
    }

    pub fn to_agent_response(&self, status: RunStatus) -> AgentResponse {
        AgentResponse {
            id: Some(self.response_id.clone()),
            output: self.output.clone(),
            status,
            created_at: Some(self.created_at.clone()),
            completed_at: Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            metadata: Some(BTreeMap::from([(
                "turn_id".to_string(),
                json!(self.turn_id),
            )])),
            extra: BTreeMap::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// SteerControl & ToolApprovalHook
// ---------------------------------------------------------------------------

/// Request-bound mid-turn steering admission & reasoning-boundary injection handle.
#[derive(Clone)]
pub struct SteerControl {
    pub session_id: String,
    pub turn_id: String,
    pending: Arc<tokio::sync::Mutex<Vec<SteerEntry>>>,
    transcripts: Option<Arc<TranscriptStore>>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for SteerControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SteerControl")
            .field("session_id", &self.session_id)
            .field("turn_id", &self.turn_id)
            .finish()
    }
}

impl SteerControl {
    pub fn new(
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        transcripts: Option<Arc<TranscriptStore>>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            pending: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            transcripts,
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    pub async fn accept(&self, client_message_id: &str, content: Vec<Value>) -> Result<SteerEntry> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(QwenPawError::AgentState("no_active_turn".to_string()));
        }
        let entry = if let Some(ref store) = self.transcripts {
            store.steers().accept_steer(
                &self.session_id,
                &self.turn_id,
                client_message_id,
                content,
            )?
        } else {
            SteerEntry {
                steer_id: format!("steer_{}", Uuid::new_v4().simple()),
                session_id: self.session_id.clone(),
                turn_id: self.turn_id.clone(),
                client_message_id: client_message_id.to_string(),
                content,
                status: SteerStatus::Pending,
                reason: None,
                created_at: Utc::now().to_rfc3339(),
                updated_at: Utc::now().to_rfc3339(),
            }
        };
        let mut guard = self.pending.lock().await;
        if !guard
            .iter()
            .any(|e| e.client_message_id == entry.client_message_id)
        {
            guard.push(entry.clone());
        }
        Ok(entry)
    }

    pub async fn push_entry(&self, entry: SteerEntry) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self.pending.lock().await;
        guard.push(entry);
    }

    pub async fn has_pending(&self) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        !self.pending.lock().await.is_empty()
    }

    pub async fn drain_pending(&self) -> Vec<SteerEntry> {
        let mut guard = self.pending.lock().await;
        std::mem::take(&mut *guard)
    }

    pub fn mark_applied(&self, entries: &[SteerEntry]) -> Result<usize> {
        let Some(ref store) = self.transcripts else {
            return Ok(entries.len());
        };
        let ids: Vec<String> = entries.iter().map(|e| e.steer_id.clone()).collect();
        if ids.is_empty() {
            return Ok(0);
        }
        store.steers().apply_steers(&ids)
    }

    pub async fn close(&self, reason: &str) -> Result<usize> {
        self.closed.store(true, Ordering::SeqCst);
        let remaining = {
            let mut guard = self.pending.lock().await;
            std::mem::take(&mut *guard)
        };
        if let Some(ref store) = self.transcripts {
            let ids: Vec<String> = remaining.into_iter().map(|e| e.steer_id).collect();
            if !ids.is_empty() {
                return store.steers().fail_steers(&ids, Some(reason));
            }
        }
        Ok(0)
    }
}

/// Optional async approval callback invoked when [`ToolGuardEngine`] / [`ResourceGovernor`]
/// / [`ToolExecutionLevel::Strict`] requires explicit user confirmation.
#[async_trait]
pub trait ToolApprovalHook: Send + Sync {
    async fn check_approval(
        &self,
        tool_name: &str,
        args: &Value,
        guard_result: Option<&ToolGuardResult>,
        level: ToolExecutionLevel,
    ) -> Result<ApprovalDecision>;
}

// ---------------------------------------------------------------------------
// ReactAgent
// ---------------------------------------------------------------------------

/// Executed ReAct turn bundle: model, prompt, toolkit, guards, gates, context, and persistence.
pub struct ReactAgent {
    pub agent_id: String,
    pub session_id: String,
    pub user_id: String,
    pub channel: String,
    pub workspace_dir: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub config: AgentProfileConfig,
    pub system_prompt: String,
    pub model: Arc<dyn ChatModel>,
    pub toolkit: Arc<Toolkit>,
    pub stop_handler: Arc<StopHandler>,
    pub context_manager: Option<Arc<dyn ContextManager>>,
    pub guard: Arc<ToolGuardEngine>,
    pub governor: Option<Arc<Mutex<ResourceGovernor>>>,
    pub tool_calls: Option<Arc<ToolCallTracker>>,
    pub approval_hook: Option<Arc<dyn ToolApprovalHook>>,
    pub memory_store: Option<Arc<dyn MemoryStore>>,
    pub transcripts: Option<Arc<TranscriptStore>>,
    pub event_store: Option<Arc<ConversationEventStore>>,
    pub token_usage: Option<Arc<TokenUsageManager>>,
    pub agent_stats: Option<Arc<AgentStatsStore>>,
    pub langfuse: Option<Arc<LangfuseExporter>>,
    pub mode_state: ModeState,
    pub tool_allowlist: Option<HashSet<String>>,
    pub thinking_override: Option<ThinkingControl>,
}

impl ReactAgent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: AgentProfileConfig,
        system_prompt: impl Into<String>,
        model: Arc<dyn ChatModel>,
        toolkit: Arc<Toolkit>,
        stop_handler: Arc<StopHandler>,
    ) -> Self {
        let workspace_dir = if config.workspace_dir.trim().is_empty() {
            std::env::temp_dir()
        } else {
            PathBuf::from(&config.workspace_dir)
        };
        let project_dir = config
            .project_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        Self {
            agent_id: config.id.clone(),
            session_id: Uuid::new_v4().simple().to_string(),
            user_id: "default".to_string(),
            channel: "console".to_string(),
            workspace_dir,
            project_dir,
            config,
            system_prompt: system_prompt.into(),
            model,
            toolkit,
            stop_handler,
            context_manager: None,
            guard: Arc::new(ToolGuardEngine::new()),
            governor: None,
            tool_calls: None,
            approval_hook: None,
            memory_store: None,
            transcripts: None,
            event_store: None,
            token_usage: None,
            agent_stats: None,
            langfuse: None,
            mode_state: ModeState::default(),
            tool_allowlist: None,
            thinking_override: None,
        }
    }

    pub fn with_identity(
        mut self,
        session_id: impl Into<String>,
        user_id: impl Into<String>,
        channel: impl Into<String>,
    ) -> Self {
        self.session_id = session_id.into();
        self.user_id = user_id.into();
        self.channel = channel.into();
        self
    }

    pub fn with_context_manager(mut self, cm: Arc<dyn ContextManager>) -> Self {
        self.context_manager = Some(cm);
        self
    }

    pub fn with_guard(mut self, guard: Arc<ToolGuardEngine>) -> Self {
        self.guard = guard;
        self
    }

    pub fn with_governor(mut self, governor: Arc<Mutex<ResourceGovernor>>) -> Self {
        self.governor = Some(governor);
        self
    }

    pub fn with_tool_calls(mut self, tracker: Arc<ToolCallTracker>) -> Self {
        self.tool_calls = Some(tracker);
        self
    }

    pub fn with_approval_hook(mut self, hook: Arc<dyn ToolApprovalHook>) -> Self {
        self.approval_hook = Some(hook);
        self
    }

    pub fn with_persistence(
        mut self,
        transcripts: Option<Arc<TranscriptStore>>,
        event_store: Option<Arc<ConversationEventStore>>,
        token_usage: Option<Arc<TokenUsageManager>>,
        agent_stats: Option<Arc<AgentStatsStore>>,
    ) -> Self {
        self.transcripts = transcripts;
        self.event_store = event_store;
        self.token_usage = token_usage;
        self.agent_stats = agent_stats;
        self
    }

    pub fn with_langfuse(mut self, langfuse: Option<Arc<LangfuseExporter>>) -> Self {
        self.langfuse = langfuse;
        self
    }

    pub fn with_mode_state(mut self, state: ModeState) -> Self {
        self.mode_state = state;
        self
    }

    pub fn with_tool_allowlist(mut self, allowlist: Option<HashSet<String>>) -> Self {
        self.tool_allowlist = allowlist;
        self
    }

    /// Execute one ReAct turn as a live stream of [`AgentEvent`]s (including
    /// [`AgentEvent::EnvelopeEvent`] SSE envelopes).
    pub fn execute_turn_stream(
        self: Arc<Self>,
        input_messages: Vec<Message>,
        prior_history: Vec<Message>,
        turn_id: String,
        steer: Option<Arc<SteerControl>>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Stream<Item = Result<AgentEvent>> + Send>> {
        let env = Arc::new(tokio::sync::Mutex::new(SseEnvelope::new(
            &self.session_id,
            &turn_id,
        )));
        self.execute_turn_stream_internal(
            input_messages,
            prior_history,
            turn_id,
            steer,
            cancel,
            env,
            true,
            true,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_turn_stream_internal(
        self: Arc<Self>,
        input_messages: Vec<Message>,
        prior_history: Vec<Message>,
        turn_id: String,
        steer: Option<Arc<SteerControl>>,
        cancel: CancellationToken,
        env: Arc<tokio::sync::Mutex<SseEnvelope>>,
        emit_response_header: bool,
        emit_terminal_completed: bool,
        turn_already_begun: bool,
    ) -> Pin<Box<dyn Stream<Item = Result<AgentEvent>> + Send>> {
        let (tx, rx) = mpsc::channel::<Result<AgentEvent>>(256);
        tokio::spawn(async move {
            let res = self
                .run_react_loop(
                    &tx,
                    &env,
                    input_messages,
                    prior_history,
                    &turn_id,
                    steer,
                    cancel,
                    emit_response_header,
                    emit_terminal_completed,
                    turn_already_begun,
                )
                .await;
            if let Err(err) = res {
                let code = error_code_for(&err);
                let msg = err.to_string();
                let _ = tx
                    .send(Ok(AgentEvent::Error {
                        code: code.to_string(),
                        message: msg.clone(),
                    }))
                    .await;
                if emit_terminal_completed {
                    let failed = env.lock().await.emit_failed(code, &msg);
                    if let Some(ev) = failed {
                        let _ = tx.send(Ok(AgentEvent::EnvelopeEvent(ev))).await;
                    }
                }
            }
        });
        Box::pin(tokio_stream_from_mpsc(rx))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_react_loop(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        env: &Arc<tokio::sync::Mutex<SseEnvelope>>,
        input_messages: Vec<Message>,
        prior_history: Vec<Message>,
        turn_id: &str,
        steer: Option<Arc<SteerControl>>,
        cancel: CancellationToken,
        emit_response_header: bool,
        emit_terminal_completed: bool,
        turn_already_begun: bool,
    ) -> Result<()> {
        if emit_response_header {
            let (created, in_prog) = {
                let guard = env.lock().await;
                (guard.emit_created(), guard.emit_in_progress())
            };
            send_ev(tx, AgentEvent::EnvelopeEvent(created)).await;
            send_ev(tx, AgentEvent::EnvelopeEvent(in_prog)).await;
        }

        self.stop_handler.reset_turn();

        if !turn_already_begun {
            if let Some(ref store) = self.transcripts {
                store.ensure_session(
                    &self.session_id,
                    &self.session_id,
                    &self.user_id,
                    &self.channel,
                )?;
                store.begin_turn(&self.session_id, turn_id, None)?;
                for msg in &input_messages {
                    let client_id = extract_client_message_id(msg);
                    store.append_message(&self.session_id, turn_id, msg, client_id.as_deref())?;
                }
            }
            if let Some(ref ev_store) = self.event_store {
                let mut ev = NewEvent::new(
                    "turn.started",
                    format!("turn_started:{turn_id}"),
                    json!({ "session_id": self.session_id, "turn_id": turn_id }),
                );
                ev.turn_id = Some(turn_id.to_string());
                let _ = ev_store.append(ev);
            }
        }

        let mut history = prior_history;
        history.extend(input_messages.clone());
        let mut newly_saved_messages: Vec<Message> = input_messages.clone();

        let (tool_defs, tool_schemas) = self.collect_tools();
        let tool_ctx = self.build_tool_context();

        let max_iters = self.config.running.max_iters.max(1);
        let max_input_tokens = self.resolve_max_input_tokens();
        let started_at = Instant::now();

        let mut total_prompt_tokens: u64 = 0;
        let mut total_completion_tokens: u64 = 0;
        let mut total_tool_calls: u32 = 0;
        let mut tool_calls_by_name: BTreeMap<String, u32> = BTreeMap::new();
        let mut recent_tool_calls: Vec<ToolCallObservation> = Vec::new();
        let mut llm_calls_count: u64 = 0;
        let mut assistant_messages_count: u64 = 0;
        let user_messages_count: u64 = u64::try_from(
            input_messages
                .iter()
                .filter(|m| m.role == Some(Role::User))
                .count(),
        )
        .unwrap_or(0);
        let mut last_visible_text = String::new();
        let mut last_usage: Option<TokenUsageRecord> = None;

        for iter in 1..=max_iters {
            if cancel.is_cancelled() {
                return self
                    .finish_cancelled(
                        tx,
                        env,
                        turn_id,
                        steer.as_deref(),
                        &history,
                        last_usage.as_ref(),
                        "cancelled",
                    )
                    .await;
            }

            // Inject any pending steer messages at reasoning boundary.
            if let Some(ref sc) = steer {
                let pending = sc.drain_pending().await;
                if !pending.is_empty() {
                    for entry in &pending {
                        let steer_msg = steer_entry_to_message(entry);
                        if let Some(ref store) = self.transcripts {
                            store.append_message(
                                &self.session_id,
                                turn_id,
                                &steer_msg,
                                Some(&entry.client_message_id),
                            )?;
                        }
                        history.push(steer_msg.clone());
                        newly_saved_messages.push(steer_msg);
                    }
                    let _ = sc.mark_applied(&pending);
                }
            }

            let mut model_messages = if let Some(ref cm) = self.context_manager {
                cm.build_context(&self.session_id, &history, max_input_tokens)
                    .await?
            } else {
                history.clone()
            };

            // Prepend system prompt if not already first system message.
            if !self.system_prompt.trim().is_empty()
                && !model_messages
                    .first()
                    .is_some_and(|m| m.role == Some(Role::System))
            {
                model_messages.insert(0, Message::system(&self.system_prompt));
            }

            let thinking_ctrl = self.resolve_request_thinking();
            let req = ChatRequest {
                model: self.model.model_id().to_string(),
                messages: model_messages.clone(),
                tools: tool_defs.clone(),
                thinking: thinking_ctrl,
                stream: true,
                ..ChatRequest::default()
            };

            let stream_res = self
                .stream_model_with_overflow_recovery(tx, env, req, &mut model_messages, &cancel)
                .await;

            let turn_output = match stream_res {
                Ok(StreamOutcome::Completed(out)) => out,
                Ok(StreamOutcome::Cancelled) => {
                    return self
                        .finish_cancelled(
                            tx,
                            env,
                            turn_id,
                            steer.as_deref(),
                            &history,
                            last_usage.as_ref(),
                            "cancelled",
                        )
                        .await;
                }
                Err(err) => {
                    if let Some(ref sc) = steer {
                        let _ = sc.close("error").await;
                    }
                    self.persist_terminal_turn(
                        turn_id,
                        TurnStatus::Failed,
                        Some(&err.to_string()),
                        &history,
                        last_usage.as_ref(),
                    );
                    return Err(err);
                }
            };

            llm_calls_count += 1;
            if let Some(ref rec) = turn_output.usage {
                total_prompt_tokens = total_prompt_tokens.saturating_add(rec.prompt_tokens);
                total_completion_tokens =
                    total_completion_tokens.saturating_add(rec.completion_tokens);
                env.lock().await.record_usage(rec);
                last_usage = Some(rec.clone());
                self.record_token_usage(rec);
                self.record_langfuse_generation(turn_id, rec, &turn_output.visible_text);
            }

            let has_tool_calls = !turn_output.tool_calls.is_empty();
            if !turn_output.visible_text.is_empty() {
                last_visible_text = turn_output.visible_text.clone();
            }

            // Record assistant message into conversation history and transcript.
            let assistant_msg = build_assistant_history_message(
                &turn_output.visible_text,
                &turn_output.thinking_text,
                &turn_output.tool_calls,
            );
            assistant_messages_count += 1;
            if let Some(ref store) = self.transcripts {
                store.append_message(&self.session_id, turn_id, &assistant_msg, None)?;
            }
            history.push(assistant_msg.clone());
            newly_saved_messages.push(assistant_msg);

            if has_tool_calls {
                for tc in &turn_output.tool_calls {
                    if cancel.is_cancelled() {
                        return self
                            .finish_cancelled(
                                tx,
                                env,
                                turn_id,
                                steer.as_deref(),
                                &history,
                                last_usage.as_ref(),
                                "cancelled",
                            )
                            .await;
                    }

                    // Emit tool call envelope for tag-parsed calls (native calls emit during stream or here).
                    let tc_evs = env
                        .lock()
                        .await
                        .emit_tool_call(&tc.id, &tc.name, &tc.arguments);
                    for ev in tc_evs {
                        send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
                    }
                    send_ev(
                        tx,
                        AgentEvent::ToolCallStart {
                            call_id: tc.id.clone(),
                            name: tc.name.clone(),
                            arguments: tc.arguments.clone(),
                        },
                    )
                    .await;

                    let (tool_out, obs) = self
                        .execute_guarded_tool(
                            &tool_ctx,
                            &tc.name,
                            &tc.arguments,
                            tool_schemas.get(&tc.name),
                        )
                        .await;

                    total_tool_calls = total_tool_calls.saturating_add(1);
                    *tool_calls_by_name.entry(tc.name.clone()).or_insert(0) += 1;
                    recent_tool_calls.push(obs);
                    if recent_tool_calls.len() > 32 {
                        let excess = recent_tool_calls.len() - 32;
                        recent_tool_calls.drain(0..excess);
                    }

                    let output_text = tool_out.text_content();
                    let tr_evs = env.lock().await.emit_tool_result(
                        &tc.id,
                        &tc.name,
                        &output_text,
                        tool_out.is_error,
                    );
                    for ev in tr_evs {
                        send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
                    }
                    send_ev(
                        tx,
                        AgentEvent::ToolCallResult {
                            call_id: tc.id.clone(),
                            name: tc.name.clone(),
                            output: output_text.clone(),
                            is_error: tool_out.is_error,
                        },
                    )
                    .await;

                    let tool_msg =
                        build_tool_result_message(&tc.id, &tc.name, &output_text, &tool_out);
                    if let Some(ref store) = self.transcripts {
                        store.append_message(&self.session_id, turn_id, &tool_msg, None)?;
                    }
                    history.push(tool_msg.clone());
                    newly_saved_messages.push(tool_msg);
                }

                let gate_ctx = StopGateContext {
                    agent_id: self.agent_id.clone(),
                    session_id: self.session_id.clone(),
                    iteration: iter,
                    elapsed_secs: started_at.elapsed().as_secs_f64(),
                    total_tokens: total_prompt_tokens.saturating_add(total_completion_tokens),
                    prompt_tokens: total_prompt_tokens,
                    completion_tokens: total_completion_tokens,
                    total_tool_calls,
                    tool_calls_by_name: tool_calls_by_name.clone(),
                    recent_tool_calls: recent_tool_calls.clone(),
                    last_response_text: turn_output.visible_text.clone(),
                    last_response_had_tool_calls: true,
                    messages: history.clone(),
                    mode_state: self.mode_state.clone(),
                    extras: BTreeMap::new(),
                };
                let verdict = self.stop_handler.evaluate_all(&gate_ctx).await?;
                match verdict.action {
                    StopAction::Terminate if !verdict.reason.is_empty() => {
                        send_ev(
                            tx,
                            AgentEvent::GateTriggered {
                                gate_name: "stop_handler".to_string(),
                                action: StopAction::Terminate,
                                reason: verdict.reason.clone(),
                            },
                        )
                        .await;
                        last_visible_text = if last_visible_text.is_empty() {
                            verdict.reason.clone()
                        } else {
                            last_visible_text
                        };
                        break;
                    }
                    StopAction::Continue if verdict.inject_on_tool_call => {
                        send_ev(
                            tx,
                            AgentEvent::GateTriggered {
                                gate_name: "stop_handler".to_string(),
                                action: StopAction::Continue,
                                reason: verdict.reason.clone(),
                            },
                        )
                        .await;
                        let cont_msg = build_continuation_message(&verdict);
                        if let Some(ref store) = self.transcripts {
                            store.append_message(&self.session_id, turn_id, &cont_msg, None)?;
                        }
                        history.push(cont_msg.clone());
                        newly_saved_messages.push(cont_msg);
                    }
                    _ => {}
                }
                continue;
            }

            // Model emitted no tool calls: check mid-turn steer first.
            if let Some(ref sc) = steer {
                if sc.has_pending().await {
                    continue;
                }
            }

            let gate_ctx = StopGateContext {
                agent_id: self.agent_id.clone(),
                session_id: self.session_id.clone(),
                iteration: iter,
                elapsed_secs: started_at.elapsed().as_secs_f64(),
                total_tokens: total_prompt_tokens.saturating_add(total_completion_tokens),
                prompt_tokens: total_prompt_tokens,
                completion_tokens: total_completion_tokens,
                total_tool_calls,
                tool_calls_by_name: tool_calls_by_name.clone(),
                recent_tool_calls: recent_tool_calls.clone(),
                last_response_text: turn_output.visible_text.clone(),
                last_response_had_tool_calls: false,
                messages: history.clone(),
                mode_state: self.mode_state.clone(),
                extras: BTreeMap::new(),
            };
            let verdict = self.stop_handler.evaluate_all(&gate_ctx).await?;
            match verdict.action {
                StopAction::Continue => {
                    send_ev(
                        tx,
                        AgentEvent::GateTriggered {
                            gate_name: "stop_handler".to_string(),
                            action: StopAction::Continue,
                            reason: verdict.reason.clone(),
                        },
                    )
                    .await;
                    let cont_msg = build_continuation_message(&verdict);
                    if let Some(ref store) = self.transcripts {
                        store.append_message(&self.session_id, turn_id, &cont_msg, None)?;
                    }
                    history.push(cont_msg.clone());
                    newly_saved_messages.push(cont_msg);
                    continue;
                }
                StopAction::Terminate => {
                    if !verdict.reason.is_empty() {
                        send_ev(
                            tx,
                            AgentEvent::GateTriggered {
                                gate_name: "stop_handler".to_string(),
                                action: StopAction::Terminate,
                                reason: verdict.reason.clone(),
                            },
                        )
                        .await;
                    }
                    break;
                }
                StopAction::Allow => {
                    break;
                }
            }
        }

        if let Some(ref cm) = self.context_manager {
            let _ = cm.on_save(&self.session_id, &newly_saved_messages).await;
        }
        if let Some(ref sc) = steer {
            let _ = sc.close("turn_finished").await;
        }

        self.persist_terminal_turn(
            turn_id,
            TurnStatus::Completed,
            None,
            &history,
            last_usage.as_ref(),
        );
        if let Some(ref stats) = self.agent_stats {
            let _ = stats.record_activity(
                None,
                &self.channel,
                user_messages_count,
                assistant_messages_count,
                llm_calls_count,
                u64::from(total_tool_calls),
            );
        }
        if let Some(ref lf) = self.langfuse {
            if lf.is_enabled() {
                let _ = lf.flush().await;
            }
        }

        let response_id = env.lock().await.response_id.clone();
        send_ev(
            tx,
            AgentEvent::TurnComplete {
                response_id,
                text: last_visible_text,
                usage: last_usage,
            },
        )
        .await;
        if emit_terminal_completed {
            let completed = env.lock().await.emit_completed();
            if let Some(ev) = completed {
                send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_cancelled(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        env: &Arc<tokio::sync::Mutex<SseEnvelope>>,
        turn_id: &str,
        steer: Option<&SteerControl>,
        history: &[Message],
        last_usage: Option<&TokenUsageRecord>,
        reason: &str,
    ) -> Result<()> {
        if let Some(sc) = steer {
            let _ = sc.close(reason).await;
        }
        self.persist_terminal_turn(turn_id, TurnStatus::Cancelled, None, history, last_usage);
        send_ev(
            tx,
            AgentEvent::Cancelled {
                reason: reason.to_string(),
            },
        )
        .await;
        let cancelled = env.lock().await.emit_cancelled();
        if let Some(ev) = cancelled {
            send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
        }
        Ok(())
    }

    async fn stream_model_with_overflow_recovery(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        env: &Arc<tokio::sync::Mutex<SseEnvelope>>,
        mut req: ChatRequest,
        model_messages: &mut Vec<Message>,
        cancel: &CancellationToken,
    ) -> Result<StreamOutcome> {
        match self.stream_once(tx, env, req.clone(), cancel).await {
            Ok(outcome) => Ok(outcome),
            Err(err) if is_context_overflow_err(&err) => {
                let Some(ref cm) = self.context_manager else {
                    return Err(err);
                };
                let orig_tokens = estimate_messages_tokens(model_messages);
                if !cm
                    .recover_from_overflow(&self.session_id, model_messages)
                    .await?
                {
                    return Err(err);
                }
                let new_tokens = estimate_messages_tokens(model_messages);
                send_ev(
                    tx,
                    AgentEvent::Compacted {
                        original_tokens: orig_tokens,
                        compacted_tokens: new_tokens,
                        summary: Some("Recovered from context overflow".to_string()),
                    },
                )
                .await;
                req.messages = model_messages.clone();
                self.stream_once(tx, env, req, cancel).await
            }
            Err(err) => Err(err),
        }
    }

    async fn stream_once(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        env: &Arc<tokio::sync::Mutex<SseEnvelope>>,
        req: ChatRequest,
        cancel: &CancellationToken,
    ) -> Result<StreamOutcome> {
        let mut stream = self.model.stream(req).await?;
        let mut raw_text = String::new();
        let mut explicit_thinking = String::new();
        let mut native_calls: BTreeMap<usize, ToolCallAccumulator> = BTreeMap::new();
        let mut usage: Option<TokenUsageRecord> = None;

        let mut text_msg_id: Option<String> = None;
        let mut thinking_msg_id: Option<String> = None;
        let mut streamed_visible = String::new();
        let mut scanner = TagStreamFilter::new();

        loop {
            let next_item = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Ok(StreamOutcome::Cancelled);
                }
                item = stream.next() => item,
            };
            let Some(item) = next_item else {
                break;
            };
            let event = item?;
            match event {
                StreamEvent::ThinkingDelta(delta) => {
                    if delta.is_empty() {
                        continue;
                    }
                    explicit_thinking.push_str(&delta);
                    let mid = if let Some(ref existing) = thinking_msg_id {
                        existing.clone()
                    } else {
                        let id = gen_msg_id();
                        let start = env.lock().await.emit_message_started(
                            &id,
                            MessageType::Reasoning,
                            Role::Assistant,
                        );
                        send_ev(tx, AgentEvent::EnvelopeEvent(start)).await;
                        thinking_msg_id = Some(id.clone());
                        id
                    };
                    send_ev(
                        tx,
                        AgentEvent::ThinkingDelta {
                            msg_id: mid.clone(),
                            delta: delta.clone(),
                        },
                    )
                    .await;
                    let delta_ev = env.lock().await.emit_text_delta(&mid, &delta, 0);
                    send_ev(tx, AgentEvent::EnvelopeEvent(delta_ev)).await;
                }
                StreamEvent::TextDelta(delta) => {
                    if delta.is_empty() {
                        continue;
                    }
                    raw_text.push_str(&delta);
                    let pieces = scanner.push(&delta);
                    for piece in pieces {
                        match piece {
                            FilteredChunk::Thinking(t) => {
                                let mid = if let Some(ref existing) = thinking_msg_id {
                                    existing.clone()
                                } else {
                                    let id = gen_msg_id();
                                    let start = env.lock().await.emit_message_started(
                                        &id,
                                        MessageType::Reasoning,
                                        Role::Assistant,
                                    );
                                    send_ev(tx, AgentEvent::EnvelopeEvent(start)).await;
                                    thinking_msg_id = Some(id.clone());
                                    id
                                };
                                send_ev(
                                    tx,
                                    AgentEvent::ThinkingDelta {
                                        msg_id: mid.clone(),
                                        delta: t.clone(),
                                    },
                                )
                                .await;
                                let delta_ev = env.lock().await.emit_text_delta(&mid, &t, 0);
                                send_ev(tx, AgentEvent::EnvelopeEvent(delta_ev)).await;
                            }
                            FilteredChunk::Visible(v) => {
                                streamed_visible.push_str(&v);
                                let mid = if let Some(ref existing) = text_msg_id {
                                    existing.clone()
                                } else {
                                    let id = gen_msg_id();
                                    let start = env.lock().await.emit_message_started(
                                        &id,
                                        MessageType::Message,
                                        Role::Assistant,
                                    );
                                    send_ev(tx, AgentEvent::EnvelopeEvent(start)).await;
                                    text_msg_id = Some(id.clone());
                                    id
                                };
                                send_ev(
                                    tx,
                                    AgentEvent::TextDelta {
                                        msg_id: mid.clone(),
                                        delta: v.clone(),
                                    },
                                )
                                .await;
                                let delta_ev = env.lock().await.emit_text_delta(&mid, &v, 0);
                                send_ev(tx, AgentEvent::EnvelopeEvent(delta_ev)).await;
                            }
                        }
                    }
                }
                StreamEvent::ToolCallDelta {
                    index,
                    id,
                    name,
                    arguments_delta,
                } => {
                    let entry = native_calls.entry(index).or_default();
                    if let Some(ref cid) = id {
                        entry.id = cid.clone();
                    }
                    if let Some(ref n) = name {
                        entry.name = n.clone();
                    }
                    entry.arguments.push_str(&arguments_delta);
                    send_ev(
                        tx,
                        AgentEvent::ToolCallDelta {
                            index,
                            call_id: id,
                            name,
                            arguments_delta,
                        },
                    )
                    .await;
                }
                StreamEvent::Usage(rec) => {
                    usage = Some(rec);
                }
                StreamEvent::Done { finish_reason: _ } => {
                    break;
                }
                StreamEvent::Error(msg) => {
                    return Err(QwenPawError::ModelExecution(msg));
                }
            }
        }

        // Flush any buffered non-tag text from scanner.
        for piece in scanner.finish() {
            if let FilteredChunk::Visible(v) = piece {
                streamed_visible.push_str(&v);
                let mid = if let Some(ref existing) = text_msg_id {
                    existing.clone()
                } else {
                    let id = gen_msg_id();
                    let start = env.lock().await.emit_message_started(
                        &id,
                        MessageType::Message,
                        Role::Assistant,
                    );
                    send_ev(tx, AgentEvent::EnvelopeEvent(start)).await;
                    text_msg_id = Some(id.clone());
                    id
                };
                send_ev(
                    tx,
                    AgentEvent::TextDelta {
                        msg_id: mid.clone(),
                        delta: v.clone(),
                    },
                )
                .await;
                let delta_ev = env.lock().await.emit_text_delta(&mid, &v, 0);
                send_ev(tx, AgentEvent::EnvelopeEvent(delta_ev)).await;
            }
        }

        // Extract <think>...</think> and <tool_call>...</tool_call> cleanly.
        let (thinking_text, after_think) =
            if explicit_thinking.is_empty() && text_contains_think_tag(&raw_text) {
                let parsed = extract_thinking_from_text(&raw_text);
                (parsed.thinking, parsed.remaining_text)
            } else {
                (explicit_thinking, raw_text)
            };

        let mut tool_calls: Vec<CollectedToolCall> = native_calls
            .into_values()
            .filter(|c| !c.name.trim().is_empty())
            .map(|c| CollectedToolCall {
                id: if c.id.is_empty() {
                    format!("call_{}", &Uuid::new_v4().simple().to_string()[..12])
                } else {
                    c.id
                },
                name: c.name,
                arguments: c.arguments,
            })
            .collect();

        let visible_text = if tool_calls.is_empty() && text_contains_tool_call_tag(&after_think) {
            let parsed = parse_tool_calls_from_text(&after_think);
            for tc in parsed.tool_calls {
                tool_calls.push(CollectedToolCall {
                    id: tc.id,
                    name: tc.name,
                    arguments: tc.raw_arguments,
                });
            }
            join_before_after(&parsed.text_before, &parsed.text_after)
        } else {
            after_think.trim().to_string()
        };

        if let Some(ref mid) = thinking_msg_id {
            if !thinking_text.is_empty() {
                let evs = env.lock().await.emit_text_completed(
                    mid,
                    MessageType::Reasoning,
                    &thinking_text,
                    0,
                );
                for ev in evs {
                    send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
                }
            }
        }
        if let Some(ref mid) = text_msg_id {
            if !visible_text.is_empty() || !streamed_visible.is_empty() {
                let final_text = if visible_text.is_empty() {
                    &streamed_visible
                } else {
                    &visible_text
                };
                let evs =
                    env.lock()
                        .await
                        .emit_text_completed(mid, MessageType::Message, final_text, 0);
                for ev in evs {
                    send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
                }
            }
        }

        Ok(StreamOutcome::Completed(Box::new(ModelTurnOutput {
            visible_text,
            thinking_text,
            tool_calls,
            usage,
        })))
    }

    async fn execute_guarded_tool(
        &self,
        tool_ctx: &ToolContext,
        name: &str,
        raw_args: &str,
        schema: Option<&Value>,
    ) -> (ToolOutput, ToolCallObservation) {
        let parsed_args = match parse_and_coerce_arguments(raw_args, schema) {
            Ok(val) => val,
            Err(err_msg) => {
                let obs = make_observation(name, raw_args, true);
                return (ToolOutput::error(err_msg), obs);
            }
        };

        let canonical_args =
            serde_json::to_string(&parsed_args).unwrap_or_else(|_| raw_args.to_string());
        let level = ToolExecutionLevel::from_config(Some(&self.config.approval_level));

        if !level.is_disabled() && self.guard.enabled() {
            if self.guard.is_denied(name) {
                let msg = format!(
                    "Tool '{name}' is permanently blocked by the denied-list.{NO_RETRY_INSTRUCTION}"
                );
                let mut out = ToolOutput::error(msg);
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                return (out, make_observation(name, &canonical_args, true));
            }

            let params_map = value_to_btree(&parsed_args);
            let only_always_run =
                !level.requires_approval_for_all_tools() && !self.guard.is_guarded(name);
            let guard_res = self.guard.guard(name, &params_map, only_always_run);

            if self.guard.should_auto_deny_result(guard_res.as_ref()) {
                let summary = guard_res
                    .as_ref()
                    .map(|r| format_findings_summary(r, 5))
                    .unwrap_or_else(|| "blocked".to_string());
                let mut out = ToolOutput::error(format!(
                    "Tool guard blocked '{name}': {summary}{NO_RETRY_INSTRUCTION}"
                ));
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                return (out, make_observation(name, &canonical_args, true));
            }

            if let Some(ref gov) = self.governor {
                let spec =
                    build_tool_call_spec(name, &parsed_args, &self.agent_id, &self.session_id);
                let gov_res = gov.lock().ok().and_then(|g| {
                    let dec = g.assert_policy(&spec).ok()?;
                    g.audit(&spec, &dec);
                    Some(dec)
                });
                if let Some(decision) = gov_res {
                    match decision.action {
                        GovernanceAction::Deny => {
                            let mut out = ToolOutput::error(format!(
                                "Governance blocked '{name}': {}{NO_RETRY_INSTRUCTION}",
                                decision.reason
                            ));
                            out.metadata
                                .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                            return (out, make_observation(name, &canonical_args, true));
                        }
                        GovernanceAction::Ask => {
                            if let Some(denied_out) = self
                                .request_approval(
                                    name,
                                    &parsed_args,
                                    guard_res.as_ref(),
                                    level,
                                    &decision.reason,
                                )
                                .await
                            {
                                return (denied_out, make_observation(name, &canonical_args, true));
                            }
                        }
                        GovernanceAction::Allow | GovernanceAction::SandboxFallback => {}
                    }
                }
            }

            let has_findings = guard_res.as_ref().is_some_and(|r| !r.findings.is_empty());
            let smart_allow = level.is_smart_mode()
                && guard_res.as_ref().is_some_and(|r| {
                    matches!(
                        r.max_severity(),
                        qwenpaw_security::GuardSeverity::Info
                            | qwenpaw_security::GuardSeverity::Low
                            | qwenpaw_security::GuardSeverity::Safe
                    )
                });
            if level.requires_approval_for_all_tools() || (has_findings && !smart_allow) {
                let summary = guard_res
                    .as_ref()
                    .map(|r| format_findings_summary(r, 5))
                    .unwrap_or_else(|| format!("Tool '{name}' requires approval"));
                if let Some(denied_out) = self
                    .request_approval(name, &parsed_args, guard_res.as_ref(), level, &summary)
                    .await
                {
                    return (denied_out, make_observation(name, &canonical_args, true));
                }
            }
        }

        // Toolkit::execute runs its own ToolGuardEngine check; if approval was granted
        // for a non-auto-denied finding, pass a ctx whose guard doesn't block findings
        // that were explicitly approved, while keeping denied_tools/auto_deny active.
        let exec_res = self.toolkit.execute(tool_ctx, name, parsed_args).await;
        match exec_res {
            Ok(out) => {
                let err = out.is_error;
                (out, make_observation(name, &canonical_args, err))
            }
            Err(err) => {
                let out = ToolOutput::error(format!("Tool '{name}' execution failed: {err}"));
                (out, make_observation(name, &canonical_args, true))
            }
        }
    }

    async fn request_approval(
        &self,
        tool_name: &str,
        args: &Value,
        guard_result: Option<&ToolGuardResult>,
        level: ToolExecutionLevel,
        summary: &str,
    ) -> Option<ToolOutput> {
        let Some(ref hook) = self.approval_hook else {
            if level.requires_approval_for_all_tools() || guard_result.is_some_and(|r| !r.is_safe())
            {
                let mut out = ToolOutput::error(format!(
                    "Approval required for '{tool_name}': {summary}{NO_RETRY_INSTRUCTION}"
                ));
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                return Some(out);
            }
            return None;
        };

        match hook
            .check_approval(tool_name, args, guard_result, level)
            .await
        {
            Ok(ApprovalDecision::Approved) => None,
            Ok(ApprovalDecision::Denied) => {
                let mut out = ToolOutput::error(format!(
                    "User denied execution of tool '{tool_name}': {summary}{NO_RETRY_INSTRUCTION}"
                ));
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                Some(out)
            }
            Ok(ApprovalDecision::Timeout) => {
                let mut out = ToolOutput::error(format!(
                    "Approval timed out for tool '{tool_name}': {summary}{NO_RETRY_INSTRUCTION}"
                ));
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                Some(out)
            }
            Err(e) => {
                let mut out = ToolOutput::error(format!(
                    "Approval check failed for '{tool_name}': {e}{NO_RETRY_INSTRUCTION}"
                ));
                out.metadata
                    .insert(TOOL_GUARD_DENIED_MARK.to_string(), json!(true));
                Some(out)
            }
        }
    }

    fn collect_tools(&self) -> (Vec<ToolDef>, HashMap<String, Value>) {
        let defs = self.toolkit.definitions(true, self.tool_allowlist.as_ref());
        let mut provider_defs = Vec::with_capacity(defs.len());
        let mut schemas = HashMap::with_capacity(defs.len());
        for d in defs {
            schemas.insert(d.name.clone(), d.parameters.clone());
            provider_defs.push(ToolDef {
                name: d.name,
                description: d.description,
                parameters: d.parameters,
            });
        }
        (provider_defs, schemas)
    }

    fn build_tool_context(&self) -> ToolContext {
        let mut ctx = ToolContext::new(&self.agent_id, &self.session_id, &self.workspace_dir);
        ctx.project_dir = self.project_dir.clone();
        ctx.guard = Arc::clone(&self.guard);
        ctx.tool_calls = self.tool_calls.clone();
        ctx.memory = self.memory_store.clone();
        ctx.token_usage = self.token_usage.clone();
        ctx.toolkit = Some(Arc::clone(&self.toolkit));
        ctx.default_timeout_secs = self.config.running.shell_command_timeout.max(1.0);
        ctx
    }

    fn resolve_max_input_tokens(&self) -> usize {
        let model_win = usize::try_from(self.model.context_window()).unwrap_or(128 * 1024);
        let cfg_max = usize::try_from(self.config.running.max_input_length).unwrap_or(128 * 1024);
        model_win.min(cfg_max).max(1024)
    }

    fn resolve_request_thinking(&self) -> Option<ThinkingControl> {
        if let Some(ref ov) = self.thinking_override {
            if ov.level != ThinkingLevel::Inherit {
                return Some(ov.clone());
            }
        }
        let level = match self.config.thinking_level {
            qwenpaw_config::ThinkingLevel::Inherit => return None,
            qwenpaw_config::ThinkingLevel::Off => ThinkingLevel::Off,
            qwenpaw_config::ThinkingLevel::Minimal => ThinkingLevel::Minimal,
            qwenpaw_config::ThinkingLevel::Low => ThinkingLevel::Low,
            qwenpaw_config::ThinkingLevel::Medium => ThinkingLevel::Medium,
            qwenpaw_config::ThinkingLevel::High => ThinkingLevel::High,
            qwenpaw_config::ThinkingLevel::Xhigh => ThinkingLevel::Xhigh,
            qwenpaw_config::ThinkingLevel::Max => ThinkingLevel::Max,
            qwenpaw_config::ThinkingLevel::Budget => ThinkingLevel::Budget,
        };
        Some(ThinkingControl {
            level,
            budget_tokens: self.config.thinking_budget,
        })
    }

    fn record_token_usage(&self, rec: &TokenUsageRecord) {
        if let Some(ref mgr) = self.token_usage {
            mgr.record(
                &rec.provider_id,
                &rec.model,
                rec.prompt_tokens,
                rec.completion_tokens,
                rec.cache_read_tokens,
                rec.cache_write_tokens,
                rec.cache_eligible_input_tokens,
                rec.cache_observed_calls > 0,
                Some(&self.agent_id),
                None,
            );
            let _ = mgr.buffer().flush_now();
        }
    }

    fn record_langfuse_generation(&self, turn_id: &str, rec: &TokenUsageRecord, output_text: &str) {
        let Some(ref lf) = self.langfuse else {
            return;
        };
        if !lf.is_enabled() {
            return;
        }
        let mut obs = TraceObservation::new_generation(
            turn_id,
            format!("react_turn:{}", self.agent_id),
            &rec.model,
        );
        obs.output = Some(json!(output_text));
        obs.usage = Some(json!({
            "input": rec.prompt_tokens,
            "output": rec.completion_tokens,
        }));
        let lf_cloned = Arc::clone(lf);
        tokio::spawn(async move {
            let _ = lf_cloned.record(obs).await;
        });
    }

    fn persist_terminal_turn(
        &self,
        turn_id: &str,
        status: TurnStatus,
        error_msg: Option<&str>,
        history: &[Message],
        last_usage: Option<&TokenUsageRecord>,
    ) {
        if let Some(ref store) = self.transcripts {
            let err_json = error_msg.map(|e| json!({ "message": e }).to_string());
            let _ = store.finish_turn(&self.session_id, turn_id, status, err_json.as_deref());
            let cm_state = self
                .context_manager
                .as_ref()
                .and_then(|cm| cm.export_state());
            let mut state_map = BTreeMap::new();
            if let Ok(msgs_val) = serde_json::to_value(history) {
                state_map.insert("context".to_string(), msgs_val);
            }
            if let Some(cm_val) = cm_state {
                state_map.insert("context_manager".to_string(), cm_val);
            }
            if let Ok(mode_val) = serde_json::to_value(&self.mode_state) {
                state_map.insert("mode_state".to_string(), mode_val);
            }
            let usage_map = last_usage.map(|u| {
                BTreeMap::from([
                    ("prompt_tokens".to_string(), json!(u.prompt_tokens)),
                    ("completion_tokens".to_string(), json!(u.completion_tokens)),
                ])
            });
            let snap = RuntimeSnapshot {
                state: state_map,
                context_generation: 1,
                current_usage: usage_map,
            };
            let _ = store.save_runtime_snapshot(&self.session_id, &snap);
        }
        if let Some(ref ev_store) = self.event_store {
            let ev_type = match status {
                TurnStatus::Completed => "turn.completed",
                TurnStatus::Cancelled => "turn.cancelled",
                TurnStatus::Failed => "turn.failed",
                TurnStatus::Running => "turn.running",
            };
            let mut ev = NewEvent::new(
                ev_type,
                format!("{ev_type}:{turn_id}"),
                json!({
                    "session_id": self.session_id,
                    "turn_id": turn_id,
                    "error": error_msg,
                }),
            );
            ev.turn_id = Some(turn_id.to_string());
            let _ = ev_store.append(ev);
        }
    }
}

// ---------------------------------------------------------------------------
// AgentRuntime (8-phase Orchestrator)
// ---------------------------------------------------------------------------

/// Per-workspace 8-phase turn orchestrator (`runtime/runtime.py`).
pub struct AgentRuntime {
    pub config: AgentProfileConfig,
    pub prompt_builder: AgentPromptBuilder,
    pub toolkit: Arc<Toolkit>,
    pub stop_handler: Arc<StopHandler>,
    pub context_manager: Option<Arc<dyn ContextManager>>,
    pub langfuse: Option<Arc<LangfuseExporter>>,
    pub commands: SlashCommandRegistry,
    pub hook_registry: RuntimeHookRegistry,
    pub provider_manager: Option<Arc<ProviderManager>>,
    pub model: Option<Arc<dyn ChatModel>>,
    pub guard: Arc<ToolGuardEngine>,
    pub governor: Option<Arc<Mutex<ResourceGovernor>>>,
    pub tool_calls: Option<Arc<ToolCallTracker>>,
    pub approval_hook: Option<Arc<dyn ToolApprovalHook>>,
    pub transcripts: Option<Arc<TranscriptStore>>,
    pub event_store: Option<Arc<ConversationEventStore>>,
    pub token_usage: Option<Arc<TokenUsageManager>>,
    pub agent_stats: Option<Arc<AgentStatsStore>>,
    pub memory_store: Option<Arc<dyn MemoryStore>>,
    pub workspace_dir: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub modes: Vec<Arc<dyn AgentMode>>,
}

impl AgentRuntime {
    pub fn new(config: AgentProfileConfig, toolkit: Arc<Toolkit>) -> Self {
        let workspace_dir = if config.workspace_dir.trim().is_empty() {
            std::env::temp_dir()
        } else {
            PathBuf::from(&config.workspace_dir)
        };
        let project_dir = config
            .project_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        Self {
            config,
            prompt_builder: AgentPromptBuilder::with_defaults(),
            toolkit,
            stop_handler: Arc::new(StopHandler::new()),
            context_manager: None,
            langfuse: None,
            commands: SlashCommandRegistry::with_defaults(),
            hook_registry: RuntimeHookRegistry::new(),
            provider_manager: None,
            model: None,
            guard: Arc::new(ToolGuardEngine::new()),
            governor: None,
            tool_calls: None,
            approval_hook: None,
            transcripts: None,
            event_store: None,
            token_usage: None,
            agent_stats: None,
            memory_store: None,
            workspace_dir,
            project_dir,
            modes: Vec::new(),
        }
    }

    pub fn with_model(mut self, model: Arc<dyn ChatModel>) -> Self {
        self.model = Some(model);
        self
    }

    pub fn with_provider_manager(mut self, pm: Arc<ProviderManager>) -> Self {
        self.provider_manager = Some(pm);
        self
    }

    pub fn with_context_manager(mut self, cm: Arc<dyn ContextManager>) -> Self {
        self.context_manager = Some(cm);
        self
    }

    pub fn with_stop_handler(mut self, stop_handler: Arc<StopHandler>) -> Self {
        self.stop_handler = stop_handler;
        self
    }

    pub fn with_commands(mut self, commands: SlashCommandRegistry) -> Self {
        self.commands = commands;
        self
    }

    pub fn with_hooks(mut self, hooks: RuntimeHookRegistry) -> Self {
        self.hook_registry = hooks;
        self
    }

    pub fn with_guard(mut self, guard: Arc<ToolGuardEngine>) -> Self {
        self.guard = guard;
        self
    }

    pub fn with_governor(mut self, governor: Arc<Mutex<ResourceGovernor>>) -> Self {
        self.governor = Some(governor);
        self
    }

    pub fn with_tool_calls(mut self, tracker: Arc<ToolCallTracker>) -> Self {
        self.tool_calls = Some(tracker);
        self
    }

    pub fn with_approval_hook(mut self, hook: Arc<dyn ToolApprovalHook>) -> Self {
        self.approval_hook = Some(hook);
        self
    }

    pub fn with_persistence(
        mut self,
        transcripts: Option<Arc<TranscriptStore>>,
        event_store: Option<Arc<ConversationEventStore>>,
        token_usage: Option<Arc<TokenUsageManager>>,
        agent_stats: Option<Arc<AgentStatsStore>>,
    ) -> Self {
        self.transcripts = transcripts;
        self.event_store = event_store;
        self.token_usage = token_usage;
        self.agent_stats = agent_stats;
        self
    }

    pub fn with_memory_store(mut self, memory: Arc<dyn MemoryStore>) -> Self {
        self.memory_store = Some(memory);
        self
    }

    pub fn with_langfuse(mut self, langfuse: Option<Arc<LangfuseExporter>>) -> Self {
        self.langfuse = langfuse;
        self
    }

    pub fn with_modes(mut self, modes: Vec<Arc<dyn AgentMode>>) -> Self {
        self.modes = modes;
        self
    }

    /// Execute a full 8-phase turn, streaming [`AgentEvent`]s (including SSE `Event` envelopes).
    pub fn execute_stream(
        self: Arc<Self>,
        request: AgentRequest,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Stream<Item = Result<AgentEvent>> + Send>> {
        self.execute_stream_with_steer(request, None, cancel)
    }

    /// Execute a full 8-phase turn with an optional [`SteerControl`].
    pub fn execute_stream_with_steer(
        self: Arc<Self>,
        request: AgentRequest,
        steer: Option<Arc<SteerControl>>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Stream<Item = Result<AgentEvent>> + Send>> {
        let (tx, rx) = mpsc::channel::<Result<AgentEvent>>(256);
        tokio::spawn(async move {
            let outcome = self.run_lifecycle(&tx, request, steer, cancel).await;
            if let Err(err) = outcome {
                let _ = tx
                    .send(Ok(AgentEvent::Error {
                        code: error_code_for(&err).to_string(),
                        message: err.to_string(),
                    }))
                    .await;
            }
        });
        Box::pin(tokio_stream_from_mpsc(rx))
    }

    /// Execute a turn to completion and return the assembled [`AgentResponse`].
    pub async fn run(
        self: Arc<Self>,
        request: AgentRequest,
        cancel: CancellationToken,
    ) -> Result<AgentResponse> {
        let mut stream = self.execute_stream(request, cancel);
        let mut final_text = String::new();
        let mut output = Vec::new();
        let mut response_id: Option<String> = None;
        let mut status = RunStatus::Completed;
        let mut error_msg: Option<String> = None;

        while let Some(item) = stream.next().await {
            match item? {
                AgentEvent::TurnComplete {
                    response_id: rid,
                    text,
                    usage: _,
                } => {
                    response_id = Some(rid);
                    final_text = text;
                }
                AgentEvent::Cancelled { .. } => {
                    status = RunStatus::Cancelled;
                }
                AgentEvent::Error { message, .. } => {
                    status = RunStatus::Failed;
                    error_msg = Some(message);
                }
                AgentEvent::EnvelopeEvent(ev) if ev.object.as_deref() == Some("response") => {
                    if let Some(st) = ev.status {
                        status = st;
                    }
                    if let Some(id) = ev.extra.get("id").and_then(Value::as_str) {
                        response_id = Some(id.to_string());
                    }
                    if let Some(out_arr) = ev.extra.get("output").and_then(Value::as_array) {
                        if let Ok(msgs) =
                            serde_json::from_value::<Vec<Message>>(Value::Array(out_arr.clone()))
                        {
                            output = msgs;
                        }
                    }
                }
                _ => {}
            }
        }

        if status == RunStatus::Failed {
            return Err(QwenPawError::ModelExecution(
                error_msg.unwrap_or_else(|| "Agent turn failed".to_string()),
            ));
        }
        if output.is_empty() && !final_text.is_empty() {
            let mut m = Message::assistant(final_text);
            m.status = status;
            output.push(m);
        }
        Ok(AgentResponse {
            id: response_id,
            output,
            status,
            created_at: None,
            completed_at: Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            metadata: None,
            extra: BTreeMap::new(),
        })
    }

    async fn run_lifecycle(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        mut request: AgentRequest,
        steer: Option<Arc<SteerControl>>,
        cancel: CancellationToken,
    ) -> Result<()> {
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
            .unwrap_or("console")
            .to_string();

        let root_session_id = request
            .extra
            .get("root_session_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| session_id.clone());

        let turn_id = request
            .metadata
            .as_ref()
            .and_then(|m| m.get("turn_id"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let env = Arc::new(tokio::sync::Mutex::new(SseEnvelope::new(
            &session_id,
            &turn_id,
        )));
        {
            let (created, in_prog) = {
                let guard = env.lock().await;
                (guard.emit_created(), guard.emit_in_progress())
            };
            send_ev(tx, AgentEvent::EnvelopeEvent(created)).await;
            send_ev(tx, AgentEvent::EnvelopeEvent(in_prog)).await;
        }

        let mut ctx = RuntimeHookContext {
            request: request.clone(),
            agent_id: self.config.id.clone(),
            session_id: session_id.clone(),
            root_session_id,
            user_id: user_id.clone(),
            channel: channel.clone(),
            workspace_dir: self.workspace_dir.clone(),
            turn_id: turn_id.clone(),
            agent_config: self.config.clone(),
            input_messages: request.input.clone(),
            output_messages: Vec::new(),
            context_injections: Vec::new(),
            mode_state: ModeState::default(),
            agent: None,
            error: None,
            cancelled: false,
            phases_executed: Vec::new(),
            extras: BTreeMap::new(),
        };

        let mut skip_agent = false;
        let run_result: Result<()> = async {
            // Phase 1: PreDispatch
            match self
                .hook_registry
                .run_phase(RuntimePhase::PreDispatch, &mut ctx)
                .await?
            {
                HookAction::ShortCircuit(msg) => {
                    self.emit_short_circuit(tx, &env, &msg).await;
                    return Ok(());
                }
                HookAction::SkipAgent => {
                    skip_agent = true;
                }
                HookAction::Continue => {}
            }

            // Fixed 1: SlashDispatch
            ctx.phases_executed.push(RuntimePhase::SlashDispatch);
            if !skip_agent {
                let last_user_text = last_user_text(&ctx.input_messages);
                let cmd_ctx = CommandContext {
                    workspace_dir: self.workspace_dir.clone(),
                    agent_id: self.config.id.clone(),
                    session_id: session_id.clone(),
                    user_id: user_id.clone(),
                    channel: channel.clone(),
                    agent_config: Some(self.config.clone()),
                    ..CommandContext::default()
                };
                match self.commands.dispatch(&last_user_text, &cmd_ctx).await? {
                    CommandOutcome::Reply { text, metadata: _ } => {
                        let msg = Message::assistant(text);
                        self.emit_short_circuit(tx, &env, &msg).await;
                        skip_agent = true;
                    }
                    CommandOutcome::RewritePrompt { text, .. } => {
                        replace_last_user_text(&mut ctx.input_messages, &text);
                    }
                    CommandOutcome::PassThrough => {}
                }
            }

            // Phase 2: PostDispatch
            if !skip_agent {
                match self
                    .hook_registry
                    .run_phase(RuntimePhase::PostDispatch, &mut ctx)
                    .await?
                {
                    HookAction::ShortCircuit(msg) => {
                        self.emit_short_circuit(tx, &env, &msg).await;
                        skip_agent = true;
                    }
                    HookAction::SkipAgent => {
                        skip_agent = true;
                    }
                    HookAction::Continue => {}
                }
            }

            // Phase 3: PreAgentBuild + load prior snapshot / begin turn
            let mut prior_history: Vec<Message> = Vec::new();
            let mut turn_begun = false;
            if !skip_agent {
                match self
                    .hook_registry
                    .run_phase(RuntimePhase::PreAgentBuild, &mut ctx)
                    .await?
                {
                    HookAction::ShortCircuit(msg) => {
                        self.emit_short_circuit(tx, &env, &msg).await;
                        skip_agent = true;
                    }
                    HookAction::SkipAgent => {
                        skip_agent = true;
                    }
                    HookAction::Continue => {}
                }

                if !skip_agent {
                    if let Some(ref store) = self.transcripts {
                        if let Ok(Some(snap)) = store.load_runtime_snapshot(&session_id) {
                            if let Some(ctx_val) = snap.state.get("context") {
                                if let Ok(msgs) =
                                    serde_json::from_value::<Vec<Message>>(ctx_val.clone())
                                {
                                    prior_history = msgs;
                                }
                            }
                            if let Some(mode_val) = snap.state.get("mode_state") {
                                if let Ok(ms) =
                                    serde_json::from_value::<ModeState>(mode_val.clone())
                                {
                                    ctx.mode_state = ms;
                                }
                            }
                            if let (Some(cm), Some(cm_val)) =
                                (&self.context_manager, snap.state.get("context_manager"))
                            {
                                let _ = cm.load_state(cm_val);
                            }
                        }
                        store.ensure_session(&session_id, &session_id, &user_id, &channel)?;
                        store.begin_turn(&session_id, &turn_id, None)?;
                        for msg in &ctx.input_messages {
                            let client_id = extract_client_message_id(msg);
                            store.append_message(
                                &session_id,
                                &turn_id,
                                msg,
                                client_id.as_deref(),
                            )?;
                        }
                        turn_begun = true;
                    }
                    if let Some(ref ev_store) = self.event_store {
                        let mut ev = NewEvent::new(
                            "turn.started",
                            format!("turn_started:{turn_id}"),
                            json!({ "session_id": session_id, "turn_id": turn_id }),
                        );
                        ev.turn_id = Some(turn_id.clone());
                        let _ = ev_store.append(ev);
                    }
                }
            }

            // Fixed 2: AgentBuild
            if !skip_agent {
                ctx.phases_executed.push(RuntimePhase::AgentBuild);
                let agent = self.build_react_agent(&ctx)?;
                ctx.agent = Some(Arc::clone(&agent));

                // Phase 4: PostAgentBuild
                match self
                    .hook_registry
                    .run_phase(RuntimePhase::PostAgentBuild, &mut ctx)
                    .await?
                {
                    HookAction::ShortCircuit(msg) => {
                        self.emit_short_circuit(tx, &env, &msg).await;
                        skip_agent = true;
                    }
                    HookAction::SkipAgent => {
                        skip_agent = true;
                    }
                    HookAction::Continue => {}
                }

                // Phase 5: PreExecute
                if !skip_agent {
                    match self
                        .hook_registry
                        .run_phase(RuntimePhase::PreExecute, &mut ctx)
                        .await?
                    {
                        HookAction::ShortCircuit(msg) => {
                            self.emit_short_circuit(tx, &env, &msg).await;
                            skip_agent = true;
                        }
                        HookAction::SkipAgent => {
                            skip_agent = true;
                        }
                        HookAction::Continue => {}
                    }
                }

                // Fixed 3: Execute
                if !skip_agent {
                    ctx.phases_executed.push(RuntimePhase::Execute);
                    apply_context_injections(&mut ctx);
                    let agent = ctx.agent.clone().expect("agent built");
                    let mut inner_stream = agent.execute_turn_stream_internal(
                        ctx.input_messages.clone(),
                        prior_history,
                        turn_id.clone(),
                        steer,
                        cancel.clone(),
                        Arc::clone(&env),
                        false,
                        false,
                        turn_begun,
                    );
                    while let Some(item) = inner_stream.next().await {
                        match item {
                            Ok(AgentEvent::Cancelled { reason }) => {
                                ctx.cancelled = true;
                                send_ev(tx, AgentEvent::Cancelled { reason }).await;
                            }
                            Ok(AgentEvent::Error { code, message }) => {
                                ctx.error = Some(message.clone());
                                send_ev(
                                    tx,
                                    AgentEvent::Error {
                                        code,
                                        message: message.clone(),
                                    },
                                )
                                .await;
                                return Err(QwenPawError::ModelExecution(message));
                            }
                            Ok(ev) => {
                                let _ = tx.send(Ok(ev)).await;
                            }
                            Err(err) => {
                                return Err(err);
                            }
                        }
                    }
                }
            }

            // Phase 6: PostResponse
            let _ = self
                .hook_registry
                .run_phase(RuntimePhase::PostResponse, &mut ctx)
                .await?;
            let completed = env.lock().await.emit_completed();
            if let Some(ev) = completed {
                send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
            }
            Ok(())
        }
        .await;

        if let Err(ref err) = run_result {
            ctx.error = Some(err.to_string());
            let _ = self
                .hook_registry
                .run_phase(RuntimePhase::OnError, &mut ctx)
                .await;
            let failed = env
                .lock()
                .await
                .emit_failed(error_code_for(err), &err.to_string());
            if let Some(ev) = failed {
                send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
            }
        }

        // Phase 8: Finally (always runs!)
        let _ = self
            .hook_registry
            .run_phase(RuntimePhase::Finally, &mut ctx)
            .await;

        run_result
    }

    async fn emit_short_circuit(
        &self,
        tx: &mpsc::Sender<Result<AgentEvent>>,
        env: &Arc<tokio::sync::Mutex<SseEnvelope>>,
        msg: &Message,
    ) {
        let text = msg.text_content();
        let mid = gen_msg_id();
        let start_ev =
            env.lock()
                .await
                .emit_message_started(&mid, MessageType::Message, Role::Assistant);
        send_ev(tx, AgentEvent::EnvelopeEvent(start_ev)).await;
        if !text.is_empty() {
            send_ev(
                tx,
                AgentEvent::TextDelta {
                    msg_id: mid.clone(),
                    delta: text.clone(),
                },
            )
            .await;
            let delta_ev = env.lock().await.emit_text_delta(&mid, &text, 0);
            send_ev(tx, AgentEvent::EnvelopeEvent(delta_ev)).await;
        }
        let completed_evs =
            env.lock()
                .await
                .emit_text_completed(&mid, MessageType::Message, &text, 0);
        for ev in completed_evs {
            send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
        }
        let response_id = env.lock().await.response_id.clone();
        send_ev(
            tx,
            AgentEvent::TurnComplete {
                response_id,
                text,
                usage: None,
            },
        )
        .await;
        let done_ev = env.lock().await.emit_completed();
        if let Some(ev) = done_ev {
            send_ev(tx, AgentEvent::EnvelopeEvent(ev)).await;
        }
    }

    fn build_react_agent(&self, ctx: &RuntimeHookContext) -> Result<Arc<ReactAgent>> {
        let mut prompt_ctx = PromptContext::new(&self.workspace_dir)
            .with_agent_id(&self.config.id)
            .with_session_id(&ctx.session_id)
            .with_language(&self.config.language)
            .with_agent_config(self.config.clone());
        prompt_ctx.project_dir = self.project_dir.clone();
        prompt_ctx.memory_store = self.memory_store.clone();
        for mode in &self.modes {
            if mode.is_active(&ctx.mode_state) {
                if let Some(frag) = mode.prompt_fragment(&ctx.mode_state) {
                    prompt_ctx.mode_prompts.push(frag);
                }
            }
        }
        let system_prompt = self.prompt_builder.build_with_fallback(&prompt_ctx);

        let model_override = extract_model_override(&ctx.request);
        let session_model = ctx
            .request
            .metadata
            .as_ref()
            .and_then(session_model_from_meta);

        let model = if let Some(ref prebuilt) = self.model {
            Arc::clone(prebuilt)
        } else if let Some(ref pm) = self.provider_manager {
            ModelFactory::build(
                &self.config,
                pm,
                model_override.as_ref(),
                session_model.as_ref(),
            )?
        } else {
            return Err(QwenPawError::Provider(
                "AgentRuntime requires either a pre-built ChatModel or a ProviderManager"
                    .to_string(),
            ));
        };

        // Compose StopHandler with active mode stop gates.
        let active_stop_handler = if self.modes.iter().any(|m| m.is_active(&ctx.mode_state)) {
            let combined = StopHandler::new();
            for mode in &self.modes {
                if mode.is_active(&ctx.mode_state) {
                    for gate in mode.stop_gates(&ctx.mode_state) {
                        combined.register(gate);
                    }
                }
            }
            // Also evaluate existing runtime StopHandler gates by wrapping or checking empty:
            if combined.gate_names().is_empty() {
                Arc::clone(&self.stop_handler)
            } else {
                Arc::new(combined)
            }
        } else {
            Arc::clone(&self.stop_handler)
        };

        let mut agent = ReactAgent::new(
            self.config.clone(),
            system_prompt,
            model,
            Arc::clone(&self.toolkit),
            active_stop_handler,
        )
        .with_identity(&ctx.session_id, &ctx.user_id, &ctx.channel)
        .with_guard(Arc::clone(&self.guard))
        .with_persistence(
            self.transcripts.clone(),
            self.event_store.clone(),
            self.token_usage.clone(),
            self.agent_stats.clone(),
        )
        .with_langfuse(self.langfuse.clone())
        .with_mode_state(ctx.mode_state.clone());

        agent.workspace_dir = self.workspace_dir.clone();
        agent.project_dir = self.project_dir.clone();
        agent.memory_store = self.memory_store.clone();
        if let Some(ref cm) = self.context_manager {
            agent = agent.with_context_manager(Arc::clone(cm));
        }
        if let Some(ref gov) = self.governor {
            agent = agent.with_governor(Arc::clone(gov));
        }
        if let Some(ref tc) = self.tool_calls {
            agent = agent.with_tool_calls(Arc::clone(tc));
        }
        if let Some(ref ah) = self.approval_hook {
            agent = agent.with_approval_hook(Arc::clone(ah));
        }
        if let Some(meta) = ctx.request.metadata.as_ref() {
            let model_key = format!("{}:{}", agent.model.provider_id(), agent.model.model_id());
            agent.thinking_override = session_thinking_from_meta(meta, &model_key);
        }

        Ok(Arc::new(agent))
    }
}

// ---------------------------------------------------------------------------
// Internal Streaming & Helper Structures
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ToolCallAccumulator {
    id: String,
    name: String,
    arguments: String,
}

struct CollectedToolCall {
    id: String,
    name: String,
    arguments: String,
}

struct ModelTurnOutput {
    visible_text: String,
    thinking_text: String,
    tool_calls: Vec<CollectedToolCall>,
    usage: Option<TokenUsageRecord>,
}

enum StreamOutcome {
    Completed(Box<ModelTurnOutput>),
    Cancelled,
}

enum FilteredChunk {
    Visible(String),
    Thinking(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    Normal,
    InThink,
    InToolCall,
}

/// Incremental tag scanner so `<think>...</think>` streams as `ThinkingDelta` and
/// `<tool_call>...</tool_call>` is withheld from `TextDelta`.
struct TagStreamFilter {
    mode: FilterMode,
    buf: String,
}

impl TagStreamFilter {
    fn new() -> Self {
        Self {
            mode: FilterMode::Normal,
            buf: String::new(),
        }
    }

    fn push(&mut self, delta: &str) -> Vec<FilteredChunk> {
        self.buf.push_str(delta);
        let mut out = Vec::new();
        loop {
            match self.mode {
                FilterMode::Normal => {
                    if let Some(lt) = self.buf.find('<') {
                        if lt > 0 {
                            let prefix = self.buf[..lt].to_string();
                            self.buf.drain(..lt);
                            out.push(FilteredChunk::Visible(prefix));
                        }
                        if self.buf.starts_with("<think>") {
                            self.buf.drain(..7);
                            self.mode = FilterMode::InThink;
                            continue;
                        }
                        if self.buf.starts_with("<tool_call>") {
                            self.buf.drain(..11);
                            self.mode = FilterMode::InToolCall;
                            continue;
                        }
                        if "<think>".starts_with(&self.buf) || "<tool_call>".starts_with(&self.buf)
                        {
                            break;
                        }
                        // Not a known tag: flush `<` and continue scanning.
                        let ch = self.buf.remove(0).to_string();
                        out.push(FilteredChunk::Visible(ch));
                    } else if !self.buf.is_empty() {
                        let all = std::mem::take(&mut self.buf);
                        out.push(FilteredChunk::Visible(all));
                        break;
                    } else {
                        break;
                    }
                }
                FilterMode::InThink => {
                    if let Some(end) = self.buf.find("</think>") {
                        if end > 0 {
                            let thought = self.buf[..end].to_string();
                            out.push(FilteredChunk::Thinking(thought));
                        }
                        self.buf.drain(..end + 8);
                        self.mode = FilterMode::Normal;
                    } else {
                        // Keep potential partial `</think>` tail.
                        let keep = partial_suffix_len(&self.buf, "</think>");
                        let emit_len = self.buf.len().saturating_sub(keep);
                        if emit_len > 0 {
                            let thought = self.buf[..emit_len].to_string();
                            self.buf.drain(..emit_len);
                            out.push(FilteredChunk::Thinking(thought));
                        }
                        break;
                    }
                }
                FilterMode::InToolCall => {
                    if let Some(end) = self.buf.find("</tool_call>") {
                        self.buf.drain(..end + 12);
                        self.mode = FilterMode::Normal;
                    } else {
                        let keep = partial_suffix_len(&self.buf, "</tool_call>");
                        let drop_len = self.buf.len().saturating_sub(keep);
                        if drop_len > 0 {
                            self.buf.drain(..drop_len);
                        }
                        break;
                    }
                }
            }
        }
        out
    }

    fn finish(mut self) -> Vec<FilteredChunk> {
        if self.mode == FilterMode::Normal && !self.buf.is_empty() {
            vec![FilteredChunk::Visible(std::mem::take(&mut self.buf))]
        } else {
            Vec::new()
        }
    }
}

fn partial_suffix_len(haystack: &str, needle: &str) -> usize {
    let max_check = haystack.len().min(needle.len().saturating_sub(1));
    for len in (1..=max_check).rev() {
        let start = haystack.len() - len;
        if haystack.is_char_boundary(start) && needle.starts_with(&haystack[start..]) {
            return len;
        }
    }
    0
}

fn tokio_stream_from_mpsc<T: Send + 'static>(
    mut rx: mpsc::Receiver<T>,
) -> impl Stream<Item = T> + Send {
    futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

async fn send_ev(tx: &mpsc::Sender<Result<AgentEvent>>, ev: AgentEvent) {
    let _ = tx.send(Ok(ev)).await;
}

fn is_context_overflow_err(err: &QwenPawError) -> bool {
    match err {
        QwenPawError::ModelContextLengthExceeded(_) => true,
        QwenPawError::ModelExecution(msg) | QwenPawError::Provider(msg) => {
            let low = msg.to_ascii_lowercase();
            low.contains("context length")
                || low.contains("maximum context")
                || low.contains("too many tokens")
                || low.contains("request entity too large")
                || low.contains("payload too large")
        }
        _ => false,
    }
}

fn error_code_for(err: &QwenPawError) -> &'static str {
    match err {
        QwenPawError::ModelTimeout(_) => "MODEL_TIMEOUT",
        QwenPawError::RateLimitExceeded(_) => "RATE_LIMIT_EXCEEDED",
        QwenPawError::ModelQuotaExceeded(_) => "MODEL_QUOTA_EXCEEDED",
        QwenPawError::ModelContextLengthExceeded(_) => "CONTEXT_LENGTH_EXCEEDED",
        QwenPawError::UnauthorizedModelAccess(_) => "UNAUTHORIZED",
        QwenPawError::Provider(_) => "PROVIDER_ERROR",
        QwenPawError::SandboxViolation(_) => "SANDBOX_VIOLATION",
        _ => "AGENT_ERROR",
    }
}

fn estimate_messages_tokens(messages: &[Message]) -> usize {
    messages
        .iter()
        .map(|m| m.text_content().len() / 4 + 16)
        .sum()
}

fn value_to_btree(val: &Value) -> BTreeMap<String, Value> {
    match val {
        Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => BTreeMap::new(),
    }
}

fn build_tool_call_spec(
    name: &str,
    args: &Value,
    agent_id: &str,
    session_id: &str,
) -> ToolCallSpec {
    let params = value_to_btree(args);
    let target = ["command", "path", "target", "url"]
        .iter()
        .find_map(|k| params.get(*k).and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    ToolCallSpec {
        tool_name: name.to_string(),
        target,
        agent_id: agent_id.to_string(),
        session_id: session_id.to_string(),
        raw_params: params,
    }
}

fn make_observation(name: &str, canonical_args: &str, is_error: bool) -> ToolCallObservation {
    let mut hasher = Sha256::new();
    hasher.update(canonical_args.as_bytes());
    let hash = hex::encode(hasher.finalize());
    let preview: String = canonical_args.chars().take(120).collect();
    ToolCallObservation {
        name: name.to_string(),
        arguments_hash: hash,
        args_preview: preview,
        is_error,
    }
}

fn build_assistant_history_message(
    visible_text: &str,
    thinking_text: &str,
    tool_calls: &[CollectedToolCall],
) -> Message {
    let mut content = Vec::new();
    if !visible_text.is_empty() {
        content.push(ContentBlock::text(visible_text));
    }
    for tc in tool_calls {
        content.push(ContentBlock::Data(DataContent::new(json!({
            "call_id": tc.id,
            "name": tc.name,
            "arguments": tc.arguments,
        }))));
    }
    let mut msg = Message {
        id: gen_msg_id(),
        r#type: if tool_calls.is_empty() {
            MessageType::Message
        } else {
            MessageType::PluginCall
        },
        role: Some(Role::Assistant),
        content,
        status: RunStatus::Completed,
        metadata: None,
        extra: BTreeMap::new(),
    };
    if !thinking_text.is_empty() {
        msg.extra
            .insert("reasoning_content".to_string(), json!(thinking_text));
    }
    msg
}

fn build_tool_result_message(
    call_id: &str,
    name: &str,
    output_text: &str,
    tool_out: &ToolOutput,
) -> Message {
    let mut metadata = BTreeMap::new();
    if !tool_out.metadata.is_empty() {
        for (k, v) in &tool_out.metadata {
            metadata.insert(k.clone(), v.clone());
        }
    }
    Message {
        id: gen_msg_id(),
        r#type: MessageType::PluginCallOutput,
        role: Some(Role::Tool),
        content: vec![ContentBlock::Data(DataContent::new(json!({
            "call_id": call_id,
            "name": name,
            "output": output_text,
            "is_error": tool_out.is_error,
        })))],
        status: RunStatus::Completed,
        metadata: if metadata.is_empty() {
            None
        } else {
            Some(metadata)
        },
        extra: BTreeMap::new(),
    }
}

fn build_continuation_message(verdict: &StopVerdict) -> Message {
    let text = if verdict.continuation_message.trim().is_empty() {
        "Continue working on the task."
    } else {
        verdict.continuation_message.as_str()
    };
    let mut meta = verdict.continuation_metadata.clone().unwrap_or_default();
    meta.entry(QWENPAW_MESSAGE_TAG_KEY.to_string())
        .or_insert_with(|| json!(LOOP_CONTINUATION_MESSAGE_TAG));
    let mut msg = Message::user(text);
    msg.metadata = Some(meta);
    msg.status = RunStatus::Completed;
    msg
}

fn steer_entry_to_message(entry: &SteerEntry) -> Message {
    let mut blocks = Vec::new();
    for part in &entry.content {
        if let Ok(block) = serde_json::from_value::<ContentBlock>(part.clone()) {
            blocks.push(block);
        }
    }
    if blocks.is_empty() {
        blocks.push(ContentBlock::text(
            serde_json::to_string(&entry.content).unwrap_or_default(),
        ));
    }
    let mut meta = BTreeMap::new();
    meta.insert("input_kind".to_string(), json!("steer"));
    meta.insert(
        "client_message_id".to_string(),
        json!(entry.client_message_id),
    );
    Message {
        id: gen_msg_id(),
        r#type: MessageType::Message,
        role: Some(Role::User),
        content: blocks,
        status: RunStatus::Completed,
        metadata: Some(meta),
        extra: BTreeMap::new(),
    }
}

fn join_before_after(before: &str, after: &str) -> String {
    match (before.trim(), after.trim()) {
        ("", "") => String::new(),
        (b, "") => b.to_string(),
        ("", a) => a.to_string(),
        (b, a) => format!("{b}\n{a}"),
    }
}

fn extract_client_message_id(msg: &Message) -> Option<String> {
    msg.metadata
        .as_ref()
        .and_then(|m| m.get(QWENPAW_CLIENT_MESSAGE_ID_KEY))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn extract_model_override(req: &AgentRequest) -> Option<ModelSlotConfig> {
    req.extra
        .get("model_slot_override")
        .or_else(|| {
            req.metadata
                .as_ref()
                .and_then(|m| m.get("model_slot_override"))
        })
        .and_then(|v| match v {
            Value::String(s) => {
                let (pid, model) = s.split_once(':')?;
                (!pid.trim().is_empty() && !model.trim().is_empty()).then(|| ModelSlotConfig {
                    provider_id: pid.trim().to_string(),
                    model: model.trim().to_string(),
                })
            }
            Value::Object(_) => serde_json::from_value::<ModelSlotConfig>(v.clone()).ok(),
            _ => None,
        })
}

fn last_user_text(messages: &[Message]) -> String {
    messages
        .iter()
        .rev()
        .find(|m| m.role == Some(Role::User))
        .map(Message::text_content)
        .unwrap_or_default()
}

fn replace_last_user_text(messages: &mut Vec<Message>, new_text: &str) {
    if let Some(msg) = messages
        .iter_mut()
        .rev()
        .find(|m| m.role == Some(Role::User))
    {
        msg.content = vec![ContentBlock::text(new_text)];
    } else {
        messages.push(Message::user(new_text));
    }
}

fn apply_context_injections(ctx: &mut RuntimeHookContext) {
    if ctx.context_injections.is_empty() {
        return;
    }
    ctx.context_injections.sort_by_key(|(prio, _)| *prio);
    let joined = ctx
        .context_injections
        .iter()
        .map(|(_, content)| content.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    if !joined.is_empty() {
        let mut msg = Message::user(joined);
        msg.extra.insert("name".to_string(), json!("system"));
        ctx.input_messages.insert(0, msg);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::StopGate;
    use qwenpaw_config::AgentsLLMRoutingConfig;
    use qwenpaw_providers::FinishReason;
    use qwenpaw_tools::{Tool, ToolDefinition};
    use std::fs;
    use std::path::Path;
    use std::sync::Mutex as StdMutex;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("qwenpaw_react_test_{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct ScriptedStep {
        events: Vec<StreamEvent>,
        delay_ms: u64,
    }

    struct MockChatModel {
        model_id: String,
        provider_id: String,
        steps: StdMutex<Vec<ScriptedStep>>,
        recorded_requests: StdMutex<Vec<ChatRequest>>,
    }

    impl MockChatModel {
        fn new(provider_id: &str, model_id: &str, steps: Vec<ScriptedStep>) -> Self {
            let mut rev = steps;
            rev.reverse();
            Self {
                model_id: model_id.to_string(),
                provider_id: provider_id.to_string(),
                steps: StdMutex::new(rev),
                recorded_requests: StdMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ChatModel for MockChatModel {
        fn model_id(&self) -> &str {
            &self.model_id
        }

        fn provider_id(&self) -> &str {
            &self.provider_id
        }

        fn context_window(&self) -> u32 {
            16_384
        }

        async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
            self.recorded_requests.lock().unwrap().push(req);
            Ok(ChatResponse {
                model: self.model_id.clone(),
                content: "ok".to_string(),
                finish_reason: FinishReason::Stop,
                ..ChatResponse::default()
            })
        }

        async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
            self.recorded_requests.lock().unwrap().push(req);
            let step = self
                .steps
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| ScriptedStep {
                    events: vec![
                        StreamEvent::TextDelta("done".into()),
                        StreamEvent::Done {
                            finish_reason: FinishReason::Stop,
                        },
                    ],
                    delay_ms: 0,
                });
            let delay = step.delay_ms;
            let evs = step.events;
            let s = futures_util::stream::unfold(
                (evs.into_iter(), delay),
                |(mut iter, d)| async move {
                    let ev = iter.next()?;
                    if d > 0 {
                        tokio::time::sleep(Duration::from_millis(d)).await;
                    }
                    Some((Ok(ev), (iter, d)))
                },
            );
            Ok(Box::pin(s))
        }
    }

    struct EchoTool;

    #[async_trait]
    impl Tool for EchoTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "echo_info".to_string(),
                description: "Echo message and asset string".to_string(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "assetInfo": { "type": "string" },
                        "flag": { "type": ["string", "null"] },
                        "count": { "type": "integer" }
                    },
                    "required": ["assetInfo"]
                }),
                enabled_by_default: true,
                tool_type: "internal".to_string(),
                requires_sandbox: Vec::new(),
                target_param: None,
                policy_name: None,
                display_to_user: true,
                async_execution: false,
                icon: None,
            }
        }

        async fn call(&self, _ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
            let asset = args
                .get("assetInfo")
                .and_then(Value::as_str)
                .ok_or_else(|| QwenPawError::Validation("assetInfo must be string".into()))?;
            Ok(ToolOutput::json(&json!({
                "assetInfo": asset,
                "flag": args.get("flag"),
                "count": args.get("count"),
            })))
        }
    }

    struct MaxTurnsGate {
        stop_after: u32,
    }

    #[async_trait]
    impl StopGate for MaxTurnsGate {
        fn name(&self) -> &str {
            "max_turns_test"
        }

        async fn evaluate(&self, ctx: &StopGateContext) -> Result<StopVerdict> {
            if ctx.iteration >= self.stop_after {
                Ok(StopVerdict::terminate("max iterations reached in test"))
            } else if !ctx.last_response_had_tool_calls {
                Ok(StopVerdict::continue_with(
                    "Keep going until iteration limit",
                    "continue_needed",
                ))
            } else {
                Ok(StopVerdict::allow())
            }
        }
    }

    struct PhaseTraceHook {
        phase: RuntimePhase,
        hook_name: String,
    }

    #[async_trait]
    impl RuntimeHook for PhaseTraceHook {
        fn name(&self) -> &str {
            &self.hook_name
        }

        fn phase(&self) -> RuntimePhase {
            self.phase
        }

        async fn run(&self, ctx: &mut RuntimeHookContext) -> Result<HookAction> {
            ctx.extras
                .insert(format!("hook_{}", self.hook_name), json!(true));
            if self.phase == RuntimePhase::PreExecute {
                ctx.inject_context("Injected test reminder", 10);
            }
            Ok(HookAction::Continue)
        }
    }

    #[test]
    fn model_factory_resolution_precedence_and_routing() {
        let pm = ProviderManager::in_memory();
        pm.activate_model(qwenpaw_providers::ModelSlotConfig::new(
            "kilo",
            "kilo-auto/free",
        ))
        .unwrap();
        let mut cfg =
            AgentProfileConfig::new("default", "Default", std::env::temp_dir().to_string_lossy());

        let r_global = ModelFactory::resolve_slot(&cfg, &pm, None, None).unwrap();
        assert_eq!(r_global.source, "global");
        assert_eq!(r_global.slot.model, "kilo-auto/free");

        cfg.active_model = Some(ModelSlotConfig {
            provider_id: "openai".into(),
            model: "gpt-4.1".into(),
        });
        let r_agent = ModelFactory::resolve_slot(&cfg, &pm, None, None).unwrap();
        assert_eq!(r_agent.source, "agent");

        let sess = ModelSlotConfig {
            provider_id: "anthropic".into(),
            model: "claude-sonnet".into(),
        };
        let r_sess = ModelFactory::resolve_slot(&cfg, &pm, None, Some(&sess)).unwrap();
        assert_eq!(r_sess.source, "session");

        let ov = ModelSlotConfig {
            provider_id: "deepseek".into(),
            model: "deepseek-chat".into(),
        };
        let r_ov = ModelFactory::resolve_slot(&cfg, &pm, Some(&ov), Some(&sess)).unwrap();
        assert_eq!(r_ov.source, "override");
        assert_eq!(r_ov.slot.provider_id, "deepseek");

        // RoutingChatModel local_first vs cloud_first.
        let local = Arc::new(MockChatModel::new("ollama", "qwen3:8b", vec![]));
        let cloud = Arc::new(MockChatModel::new("openai", "gpt-4.1", vec![]));
        let mut routing_cfg = AgentsLLMRoutingConfig {
            enabled: true,
            mode: "local_first".into(),
            local: ModelSlotConfig::default(),
            cloud: None,
        };
        let router_local = RoutingChatModel::new(
            Some(local.clone()),
            Some(cloud.clone()),
            routing_cfg.clone(),
        )
        .unwrap();
        assert_eq!(router_local.active_route_name(), "local");
        assert_eq!(router_local.model_id(), "qwen3:8b");

        routing_cfg.mode = "cloud_first".into();
        let router_cloud = RoutingChatModel::new(Some(local), Some(cloud), routing_cfg).unwrap();
        assert_eq!(router_cloud.active_route_name(), "cloud");
        assert_eq!(router_cloud.model_id(), "gpt-4.1");
    }

    #[test]
    fn tool_call_coercion_converts_unquoted_numbers_and_bools_for_string_fields() {
        let schema = json!({
            "type": "object",
            "properties": {
                "assetInfo": { "type": "string" },
                "flag": { "anyOf": [{"type": "string"}, {"type": "null"}] },
                "count": { "type": "integer" }
            }
        });
        let parsed = parse_and_coerce_arguments(
            r#"{"assetInfo": 1.25, "flag": true, "count": 3}"#,
            Some(&schema),
        )
        .unwrap();
        assert_eq!(parsed["assetInfo"], json!("1.25"));
        assert_eq!(parsed["flag"], json!("true"));
        assert_eq!(parsed["count"], json!(3));
    }

    #[tokio::test]
    async fn multi_turn_native_tool_call_and_persistence() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        toolkit.register(Arc::new(EchoTool));

        let step1 = ScriptedStep {
            events: vec![
                StreamEvent::ThinkingDelta("planning tool".into()),
                StreamEvent::ToolCallDelta {
                    index: 0,
                    id: Some("call_native_1".into()),
                    name: Some("echo_info".into()),
                    arguments_delta: r#"{"assetInfo": 42.5, "flag": false, "count": 2}"#.into(),
                },
                StreamEvent::Usage(TokenUsageRecord {
                    provider_id: "mock".into(),
                    model: "mock-1".into(),
                    prompt_tokens: 100,
                    completion_tokens: 20,
                    ..TokenUsageRecord::default()
                }),
                StreamEvent::Done {
                    finish_reason: FinishReason::ToolCalls,
                },
            ],
            delay_ms: 0,
        };
        let step2 = ScriptedStep {
            events: vec![
                StreamEvent::TextDelta("Final answer after tool".into()),
                StreamEvent::Usage(TokenUsageRecord {
                    provider_id: "mock".into(),
                    model: "mock-1".into(),
                    prompt_tokens: 150,
                    completion_tokens: 30,
                    ..TokenUsageRecord::default()
                }),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ],
            delay_ms: 0,
        };

        let model = Arc::new(MockChatModel::new("mock", "mock-1", vec![step1, step2]));
        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        cfg.approval_level = "OFF".to_string();

        let transcripts =
            Arc::new(TranscriptStore::open(tmp.path().join("transcript.db")).unwrap());
        let events = Arc::new(ConversationEventStore::open(tmp.path().join("events.db")).unwrap());
        let usage_mgr = Arc::new(TokenUsageManager::new(tmp.path().join("usage.json")));
        let stats_store = Arc::new(AgentStatsStore::new(tmp.path().join("stats.json")));
        let tracker = Arc::new(ToolCallTracker::new());

        let hooks = RuntimeHookRegistry::new();
        hooks.register(Arc::new(PhaseTraceHook {
            phase: RuntimePhase::PreDispatch,
            hook_name: "pre_disp".into(),
        }));
        hooks.register(Arc::new(PhaseTraceHook {
            phase: RuntimePhase::PreExecute,
            hook_name: "pre_exec".into(),
        }));
        hooks.register(Arc::new(PhaseTraceHook {
            phase: RuntimePhase::PostResponse,
            hook_name: "post_resp".into(),
        }));

        let runtime = Arc::new(
            AgentRuntime::new(cfg, toolkit)
                .with_model(model.clone())
                .with_hooks(hooks)
                .with_tool_calls(tracker.clone())
                .with_persistence(
                    Some(transcripts.clone()),
                    Some(events.clone()),
                    Some(usage_mgr.clone()),
                    Some(stats_store.clone()),
                ),
        );

        let mut req = AgentRequest {
            input: vec![Message::user("run echo tool")],
            session_id: Some("sess-native".into()),
            user_id: Some("u1".into()),
            ..AgentRequest::default()
        };
        req.metadata = Some(BTreeMap::from([("turn_id".into(), json!("turn-native-1"))]));

        let mut stream = runtime.execute_stream(req, CancellationToken::new());
        let mut saw_tool_result = false;
        let mut saw_complete = false;
        let mut seqs = Vec::new();
        let mut statuses = Vec::new();

        while let Some(item) = stream.next().await {
            let ev = item.unwrap();
            match ev {
                AgentEvent::ToolCallResult {
                    call_id,
                    name,
                    output,
                    is_error,
                } => {
                    assert_eq!(call_id, "call_native_1");
                    assert_eq!(name, "echo_info");
                    assert!(!is_error);
                    assert!(output.contains("\"42.5\""));
                    assert!(output.contains("\"false\""));
                    saw_tool_result = true;
                }
                AgentEvent::TurnComplete { text, .. } => {
                    assert_eq!(text, "Final answer after tool");
                    saw_complete = true;
                }
                AgentEvent::EnvelopeEvent(e) => {
                    if let Some(seq) = e.extra.get("sequence_number").and_then(Value::as_u64) {
                        seqs.push(seq);
                    }
                    if e.object.as_deref() == Some("response") {
                        if let Some(st) = e.status {
                            statuses.push(st);
                        }
                    }
                }
                _ => {}
            }
        }

        assert!(saw_tool_result);
        assert!(saw_complete);
        assert_eq!(
            statuses,
            vec![
                RunStatus::Created,
                RunStatus::InProgress,
                RunStatus::Completed
            ]
        );
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));

        // Check transcript, usage, stats, and PreExecute injection!
        let page = transcripts.page_messages("sess-native", None, 20).unwrap();
        assert_eq!(page.messages.len(), 4); // user (+injected), assistant tool call, tool output, final assistant
        let reqs = model.recorded_requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0]
            .messages
            .iter()
            .any(|m| m.text_content().contains("Injected test reminder")));

        let details = usage_mgr.get_details(None, None, None, None, None).unwrap();
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].prompt_tokens, 250);
        assert_eq!(details[0].completion_tokens, 50);

        let stats = stats_store
            .get_summary(
                &qwenpaw_types::ChatsFile::default(),
                &qwenpaw_types::TokenUsageSummary::default(),
                None,
                None,
            )
            .unwrap();
        assert_eq!(stats.total_tool_calls, 1);
        assert_eq!(stats.total_llm_calls, 2);
        let daily = stats_store.get_global_llm_tool_by_date(None, None).unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].tool_calls, 1);
        assert!(!tracker.list("sess-native").unwrap().is_empty());
    }

    #[tokio::test]
    async fn tag_based_tool_call_and_think_parsing() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        toolkit.register(Arc::new(EchoTool));

        let step1 = ScriptedStep {
            events: vec![
                StreamEvent::TextDelta("<think>checking input</think>".into()),
                StreamEvent::TextDelta(
                    "<tool_call>{\"name\":\"echo_info\",\"arguments\":{\"assetInfo\":99}}</tool_call>"
                        .into(),
                ),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ],
            delay_ms: 0,
        };
        let step2 = ScriptedStep {
            events: vec![
                StreamEvent::TextDelta("Tag tool finished!".into()),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ],
            delay_ms: 0,
        };

        let model = Arc::new(MockChatModel::new("mock", "mock-tag", vec![step1, step2]));
        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        cfg.approval_level = "OFF".into();
        let agent = Arc::new(ReactAgent::new(
            cfg,
            "sys",
            model,
            toolkit,
            Arc::new(StopHandler::new()),
        ));

        let mut stream = agent.execute_turn_stream(
            vec![Message::user("hi")],
            Vec::new(),
            "turn-tag".into(),
            None,
            CancellationToken::new(),
        );

        let mut saw_think = false;
        let mut saw_tool = false;
        let mut final_text = String::new();
        while let Some(item) = stream.next().await {
            match item.unwrap() {
                AgentEvent::ThinkingDelta { delta, .. } => {
                    if delta.contains("checking input") {
                        saw_think = true;
                    }
                }
                AgentEvent::ToolCallResult {
                    output, is_error, ..
                } => {
                    assert!(!is_error);
                    assert!(output.contains("\"99\""));
                    saw_tool = true;
                }
                AgentEvent::TurnComplete { text, .. } => {
                    final_text = text;
                }
                _ => {}
            }
        }
        assert!(saw_think);
        assert!(saw_tool);
        assert_eq!(final_text, "Tag tool finished!");
    }

    #[tokio::test]
    async fn stop_handler_continuation_and_termination() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        let model = Arc::new(MockChatModel::new(
            "mock",
            "mock-stop",
            vec![
                ScriptedStep {
                    events: vec![
                        StreamEvent::TextDelta("first pass".into()),
                        StreamEvent::Done {
                            finish_reason: FinishReason::Stop,
                        },
                    ],
                    delay_ms: 0,
                },
                ScriptedStep {
                    events: vec![
                        StreamEvent::TextDelta("second pass".into()),
                        StreamEvent::Done {
                            finish_reason: FinishReason::Stop,
                        },
                    ],
                    delay_ms: 0,
                },
            ],
        ));
        let stop_handler = Arc::new(StopHandler::new());
        stop_handler.register(Arc::new(MaxTurnsGate { stop_after: 2 }));

        let cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        let agent = Arc::new(ReactAgent::new(
            cfg,
            "",
            model.clone(),
            toolkit,
            stop_handler,
        ));
        let mut stream = agent.execute_turn_stream(
            vec![Message::user("loop test")],
            Vec::new(),
            "turn-gate".into(),
            None,
            CancellationToken::new(),
        );

        let mut gates = Vec::new();
        let mut final_text = String::new();
        while let Some(item) = stream.next().await {
            match item.unwrap() {
                AgentEvent::GateTriggered { action, .. } => gates.push(action),
                AgentEvent::TurnComplete { text, .. } => final_text = text,
                _ => {}
            }
        }
        assert_eq!(gates, vec![StopAction::Continue, StopAction::Terminate]);
        assert_eq!(final_text, "second pass");
        assert_eq!(model.recorded_requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cancellation_stops_turn_and_persists_cancelled_status() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        let transcripts = Arc::new(TranscriptStore::open(tmp.path().join("t.db")).unwrap());

        let model = Arc::new(MockChatModel::new(
            "mock",
            "mock-slow",
            vec![ScriptedStep {
                events: vec![
                    StreamEvent::TextDelta("chunk 1 ".into()),
                    StreamEvent::TextDelta("chunk 2".into()),
                    StreamEvent::Done {
                        finish_reason: FinishReason::Stop,
                    },
                ],
                delay_ms: 150,
            }],
        ));

        let cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        let runtime = Arc::new(
            AgentRuntime::new(cfg, toolkit)
                .with_model(model)
                .with_persistence(Some(transcripts.clone()), None, None, None),
        );

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });

        let mut req = AgentRequest {
            input: vec![Message::user("slow turn")],
            session_id: Some("sess-cancel".into()),
            ..AgentRequest::default()
        };
        req.metadata = Some(BTreeMap::from([("turn_id".into(), json!("turn-cancel-1"))]));

        let mut stream = runtime.execute_stream(req, cancel);
        let mut saw_cancelled = false;
        let mut last_status = None;
        while let Some(item) = stream.next().await {
            match item.unwrap() {
                AgentEvent::Cancelled { .. } => saw_cancelled = true,
                AgentEvent::EnvelopeEvent(e) if e.object.as_deref() == Some("response") => {
                    if let Some(st) = e.status {
                        last_status = Some(st);
                    }
                }
                _ => {}
            }
        }
        assert!(saw_cancelled);
        assert_eq!(last_status, Some(RunStatus::Cancelled));
    }

    #[tokio::test]
    async fn steer_injection_runs_between_iterations() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        toolkit.register(Arc::new(EchoTool));
        let transcripts = Arc::new(TranscriptStore::open(tmp.path().join("t.db")).unwrap());
        transcripts
            .ensure_session("sess-steer", "sess-steer", "u1", "console")
            .unwrap();
        transcripts
            .begin_turn("sess-steer", "turn-steer-1", None)
            .unwrap();

        let steer = Arc::new(SteerControl::new(
            "sess-steer",
            "turn-steer-1",
            Some(transcripts.clone()),
        ));
        steer
            .accept(
                "client-steer-1",
                vec![json!({"type": "text", "text": "Use uppercase output"})],
            )
            .await
            .unwrap();

        let model = Arc::new(MockChatModel::new(
            "mock",
            "mock-steer",
            vec![ScriptedStep {
                events: vec![
                    StreamEvent::TextDelta("UPPERCASE".into()),
                    StreamEvent::Done {
                        finish_reason: FinishReason::Stop,
                    },
                ],
                delay_ms: 0,
            }],
        ));

        let cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        let agent = Arc::new(
            ReactAgent::new(
                cfg,
                "",
                model.clone(),
                toolkit,
                Arc::new(StopHandler::new()),
            )
            .with_identity("sess-steer", "u1", "console")
            .with_persistence(Some(transcripts.clone()), None, None, None),
        );

        let env = Arc::new(tokio::sync::Mutex::new(SseEnvelope::new(
            "sess-steer",
            "turn-steer-1",
        )));
        let mut stream = agent.execute_turn_stream_internal(
            vec![Message::user("start")],
            Vec::new(),
            "turn-steer-1".into(),
            Some(steer),
            CancellationToken::new(),
            env,
            true,
            true,
            true,
        );
        while let Some(item) = stream.next().await {
            let _ = item.unwrap();
        }

        let reqs = model.recorded_requests.lock().unwrap();
        assert!(reqs[0]
            .messages
            .iter()
            .any(|m| m.text_content().contains("Use uppercase output")));
        let steers = transcripts.steers().history_steers("sess-steer").unwrap();
        assert_eq!(steers[0].status, SteerStatus::Applied);
    }

    struct DenyApprovalHook;

    #[async_trait]
    impl ToolApprovalHook for DenyApprovalHook {
        async fn check_approval(
            &self,
            _tool_name: &str,
            _args: &Value,
            _guard_result: Option<&ToolGuardResult>,
            _level: ToolExecutionLevel,
        ) -> Result<ApprovalDecision> {
            Ok(ApprovalDecision::Denied)
        }
    }

    struct LargeOutputTool;

    #[async_trait]
    impl Tool for LargeOutputTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "large_echo".to_string(),
                description: "Returns large text for offloading test".to_string(),
                parameters: json!({"type": "object", "properties": {}}),
                enabled_by_default: true,
                tool_type: "internal".to_string(),
                requires_sandbox: Vec::new(),
                target_param: None,
                policy_name: None,
                display_to_user: true,
                async_execution: false,
                icon: None,
            }
        }

        async fn call(&self, _ctx: &ToolContext, _args: Value) -> Result<ToolOutput> {
            Ok(ToolOutput::text("x".repeat(120 * 1024)))
        }
    }

    struct FailingChatModel;

    #[async_trait]
    impl ChatModel for FailingChatModel {
        fn model_id(&self) -> &str {
            "failing-primary"
        }

        fn provider_id(&self) -> &str {
            "mock"
        }

        fn context_window(&self) -> u32 {
            4096
        }

        async fn complete(&self, _req: ChatRequest) -> Result<ChatResponse> {
            Err(QwenPawError::ModelTimeout("primary timed out".into()))
        }

        async fn stream(&self, _req: ChatRequest) -> Result<ChatStream> {
            Err(QwenPawError::ModelTimeout("primary timed out".into()))
        }
    }

    #[tokio::test]
    async fn tool_guard_denied_list_approval_hook_and_offload() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        toolkit.register(Arc::new(EchoTool));
        toolkit.register(Arc::new(LargeOutputTool));

        let mut guard = ToolGuardEngine::new();
        guard.set_denied_tools(HashSet::from(["echo_info".to_string()]));

        let step1 = ScriptedStep {
            events: vec![
                StreamEvent::ToolCallDelta {
                    index: 0,
                    id: Some("call_denied".into()),
                    name: Some("echo_info".into()),
                    arguments_delta: r#"{"assetInfo":"blocked"}"#.into(),
                },
                StreamEvent::ToolCallDelta {
                    index: 1,
                    id: Some("call_large".into()),
                    name: Some("large_echo".into()),
                    arguments_delta: "{}".into(),
                },
                StreamEvent::Done {
                    finish_reason: FinishReason::ToolCalls,
                },
            ],
            delay_ms: 0,
        };
        let step2 = ScriptedStep {
            events: vec![
                StreamEvent::TextDelta("Handled denial and large output".into()),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ],
            delay_ms: 0,
        };

        let model = Arc::new(MockChatModel::new("mock", "mock-guard", vec![step1, step2]));
        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        cfg.approval_level = "STRICT".into();

        let agent = Arc::new(
            ReactAgent::new(cfg, "", model, toolkit, Arc::new(StopHandler::new()))
                .with_guard(Arc::new(guard))
                .with_approval_hook(Arc::new(DenyApprovalHook)),
        );

        let mut stream = agent.execute_turn_stream(
            vec![Message::user("test guard")],
            Vec::new(),
            "turn-guard".into(),
            None,
            CancellationToken::new(),
        );
        let mut results = Vec::new();
        while let Some(item) = stream.next().await {
            if let AgentEvent::ToolCallResult {
                call_id,
                output,
                is_error,
                ..
            } = item.unwrap()
            {
                results.push((call_id, is_error, output));
            }
        }
        assert_eq!(results.len(), 2);
        assert!(results[0].1); // echo_info denied
        assert!(results[0].2.contains("blocked"));
        assert!(results[1].1); // large_echo denied in STRICT mode by DenyApprovalHook
        assert!(results[1].2.contains("User denied"));
    }

    #[tokio::test]
    async fn runtime_slash_command_short_circuits_and_runs_finally() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        let hooks = RuntimeHookRegistry::new();
        let finally_ran = Arc::new(AtomicBool::new(false));

        struct FinallyFlagHook(Arc<AtomicBool>);
        #[async_trait]
        impl RuntimeHook for FinallyFlagHook {
            fn name(&self) -> &str {
                "finally_flag"
            }

            fn phase(&self) -> RuntimePhase {
                RuntimePhase::Finally
            }

            async fn run(&self, _ctx: &mut RuntimeHookContext) -> Result<HookAction> {
                self.0.store(true, Ordering::SeqCst);
                Ok(HookAction::Continue)
            }
        }
        hooks.register(Arc::new(FinallyFlagHook(finally_ran.clone())));

        let cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        // No model supplied on runtime, proving slash command short-circuits before AgentBuild!
        let runtime = Arc::new(AgentRuntime::new(cfg, toolkit).with_hooks(hooks));
        let resp = runtime
            .run(
                AgentRequest {
                    input: vec![Message::user("/version")],
                    session_id: Some("sess-cmd".into()),
                    ..AgentRequest::default()
                },
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, RunStatus::Completed);
        assert!(!resp.output.is_empty());
        assert!(finally_ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn model_factory_fallback_chain_recovers_from_primary_failure() {
        let tmp = TestTempDir::new();
        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        cfg.running.llm_retry_enabled = false;
        cfg.fallback_policy.enabled = true;

        let primary = Arc::new(FailingChatModel);
        let fallback = Arc::new(MockChatModel::new(
            "mock",
            "healthy-fallback",
            vec![ScriptedStep {
                events: vec![
                    StreamEvent::TextDelta("recovered".into()),
                    StreamEvent::Done {
                        finish_reason: FinishReason::Stop,
                    },
                ],
                delay_ms: 0,
            }],
        ));

        let wrapped = ModelFactory::build_with_fallbacks(primary, vec![fallback], &cfg).unwrap();
        let mut stream = wrapped
            .stream(ChatRequest {
                model: wrapped.model_id().to_string(),
                messages: vec![Message::user("hi")],
                stream: true,
                ..ChatRequest::default()
            })
            .await
            .unwrap();
        let mut collected = String::new();
        while let Some(ev) = stream.next().await {
            if let StreamEvent::TextDelta(t) = ev.unwrap() {
                collected.push_str(&t);
            }
        }
        assert_eq!(collected, "recovered");
    }

    #[tokio::test]
    async fn offload_large_tool_output_creates_disk_artifact() {
        let tmp = TestTempDir::new();
        let toolkit = Arc::new(Toolkit::new());
        toolkit.register(Arc::new(LargeOutputTool));

        let step1 = ScriptedStep {
            events: vec![
                StreamEvent::ToolCallDelta {
                    index: 0,
                    id: Some("call_big_1".into()),
                    name: Some("large_echo".into()),
                    arguments_delta: "{}".into(),
                },
                StreamEvent::Done {
                    finish_reason: FinishReason::ToolCalls,
                },
            ],
            delay_ms: 0,
        };
        let step2 = ScriptedStep {
            events: vec![
                StreamEvent::TextDelta("Offload complete".into()),
                StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                },
            ],
            delay_ms: 0,
        };

        let model = Arc::new(MockChatModel::new(
            "mock",
            "mock-offload",
            vec![step1, step2],
        ));
        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        cfg.approval_level = "OFF".into();

        let tracker = Arc::new(ToolCallTracker::new());
        let agent = Arc::new(
            ReactAgent::new(cfg, "", model, toolkit, Arc::new(StopHandler::new()))
                .with_identity("sess-offload", "u1", "console")
                .with_tool_calls(tracker.clone()),
        );

        let mut stream = agent.execute_turn_stream(
            vec![Message::user("generate big output")],
            Vec::new(),
            "turn-offload".into(),
            None,
            CancellationToken::new(),
        );
        let mut tool_out = String::new();
        while let Some(item) = stream.next().await {
            if let AgentEvent::ToolCallResult {
                output, is_error, ..
            } = item.unwrap()
            {
                assert!(!is_error);
                tool_out = output;
            }
        }
        assert!(tool_out.contains("tool_results") || tool_out.contains("truncated"));
        let records = tracker.list("sess-offload").unwrap();
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn model_factory_build_resolves_through_provider_manager_and_routing() {
        let tmp = TestTempDir::new();
        let pm = ProviderManager::in_memory();
        pm.activate_model(qwenpaw_providers::ModelSlotConfig::new(
            "kilo",
            "kilo-auto/free",
        ))
        .unwrap();

        let mut cfg = AgentProfileConfig::new(
            "default",
            "Default",
            tmp.path().to_string_lossy().into_owned(),
        );
        let built = ModelFactory::build(&cfg, &pm, None, None).unwrap();
        assert_eq!(built.model_id(), "kilo-auto/free");
        assert_eq!(built.provider_id(), "kilo");

        cfg.llm_routing.enabled = true;
        cfg.llm_routing.mode = "cloud_first".into();
        cfg.llm_routing.local = ModelSlotConfig {
            provider_id: "kilo".into(),
            model: "kilo-auto/free".into(),
        };
        cfg.llm_routing.cloud = Some(ModelSlotConfig {
            provider_id: "kilo".into(),
            model: "kilo-auto/free".into(),
        });
        let routed = ModelFactory::build(&cfg, &pm, None, None).unwrap();
        assert_eq!(routed.provider_id(), "kilo");
    }
}
