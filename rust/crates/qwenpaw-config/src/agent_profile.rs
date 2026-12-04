//! Per-agent `agent.json` profile configuration (`AgentProfileConfig`, `ThinkingLevel`,
//! `sanitize_agent_id`, `validate_agent_id`, and fallback profile helpers).

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::channels::ChannelConfig;
use crate::schema::{
    ACPConfig, AdvisorModeConfig, AgentMailConfig, AgentsLLMRoutingConfig, AgentsRunningConfig,
    CodingModeConfig, FallbackPolicyConfig, HeartbeatConfig, LastDispatchConfig, MCPConfig,
    ModelSlotConfig, PlanConfig, SecurityConfig, ToolsConfig,
};

const AGENT_ID_MIN_LEN: usize = 2;
const AGENT_ID_MAX_LEN: usize = 64;
const RESERVED_AGENT_IDS: &[&str] = &["default"];

/// Thinking / extended reasoning level setting on `AgentProfileConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkingLevel {
    #[default]
    Inherit,
    Off,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
    Budget,
}

fn default_backend() -> String {
    "qwenpaw".to_string()
}
fn default_language() -> String {
    "zh".to_string()
}
fn default_approval_level() -> String {
    "AUTO".to_string()
}
fn default_prompt_files() -> Vec<String> {
    vec![
        "AGENTS.md".to_string(),
        "SOUL.md".to_string(),
        "PROFILE.md".to_string(),
    ]
}

/// Complete per-agent configuration stored in `<workspace>/agent.json` (all 32 fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentProfileConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub workspace_dir: String,
    #[serde(default)]
    pub project_dir: Option<String>,
    #[serde(default)]
    pub project_dirs: Vec<BTreeMap<String, Value>>,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default)]
    pub backend_settings: BTreeMap<String, Value>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub channels: Option<ChannelConfig>,
    #[serde(default)]
    pub mcp: Option<MCPConfig>,
    #[serde(default)]
    pub heartbeat: Option<HeartbeatConfig>,
    #[serde(default)]
    pub last_dispatch: Option<LastDispatchConfig>,
    #[serde(default)]
    pub running: AgentsRunningConfig,
    #[serde(default)]
    pub llm_routing: AgentsLLMRoutingConfig,
    #[serde(default)]
    pub active_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub decision_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub fallback_models: Vec<ModelSlotConfig>,
    #[serde(default)]
    pub fallback_policy: FallbackPolicyConfig,
    #[serde(default)]
    pub subagent_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub thinking_level: ThinkingLevel,
    #[serde(default)]
    pub thinking_budget: Option<u32>,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_approval_level")]
    pub approval_level: String,
    #[serde(default = "default_prompt_files")]
    pub system_prompt_files: Vec<String>,
    #[serde(default)]
    pub tools: Option<ToolsConfig>,
    #[serde(default)]
    pub security: Option<SecurityConfig>,
    #[serde(default)]
    pub acp: Option<ACPConfig>,
    #[serde(default)]
    pub plan: PlanConfig,
    #[serde(default)]
    pub coding_mode: CodingModeConfig,
    #[serde(default)]
    pub advisor_mode: AdvisorModeConfig,
    #[serde(default)]
    pub mail: Option<AgentMailConfig>,
}

impl AgentProfileConfig {
    /// Create a default `AgentProfileConfig` with the given `id`, `name`, and `workspace_dir`.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        workspace_dir: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            workspace_dir: workspace_dir.into(),
            project_dir: None,
            project_dirs: Vec::new(),
            backend: default_backend(),
            backend_settings: BTreeMap::new(),
            template_id: None,
            channels: None,
            mcp: None,
            heartbeat: None,
            last_dispatch: None,
            running: AgentsRunningConfig::default(),
            llm_routing: AgentsLLMRoutingConfig::default(),
            active_model: None,
            decision_model: None,
            fallback_models: Vec::new(),
            fallback_policy: FallbackPolicyConfig::default(),
            subagent_model: None,
            thinking_level: ThinkingLevel::Inherit,
            thinking_budget: None,
            language: default_language(),
            approval_level: default_approval_level(),
            system_prompt_files: default_prompt_files(),
            tools: None,
            security: None,
            acp: None,
            plan: PlanConfig::default(),
            coding_mode: CodingModeConfig::default(),
            advisor_mode: AdvisorModeConfig::default(),
            mail: None,
        }
    }
}

/// Normalize raw agent ID input by stripping surrounding whitespace.
pub fn sanitize_agent_id(raw: &str) -> String {
    raw.trim().to_string()
}

fn agent_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*[a-zA-Z0-9]$").expect("valid agent id regex")
    })
}

/// Validate a custom agent ID against upstream QwenPaw length, character set,
/// reserved-name (`"default"`), and uniqueness rules.
pub fn validate_agent_id(agent_id: &str, existing_ids: &HashSet<String>) -> Result<()> {
    let len = agent_id.chars().count();
    if len < AGENT_ID_MIN_LEN {
        return Err(QwenPawError::Validation(format!(
            "Agent ID must be at least {AGENT_ID_MIN_LEN} characters, got {len}."
        )));
    }
    if len > AGENT_ID_MAX_LEN {
        return Err(QwenPawError::Validation(format!(
            "Agent ID must be at most {AGENT_ID_MAX_LEN} characters, got {len}."
        )));
    }
    if !agent_id_regex().is_match(agent_id) {
        return Err(QwenPawError::Validation(format!(
            "Agent ID '{agent_id}' contains invalid characters. Only letters, digits, hyphens, and underscores are allowed. Cannot start or end with '-' or '_'."
        )));
    }
    if RESERVED_AGENT_IDS.contains(&agent_id) {
        return Err(QwenPawError::Validation(format!(
            "Agent ID '{agent_id}' is reserved and cannot be used."
        )));
    }
    if existing_ids.contains(agent_id) {
        return Err(QwenPawError::Validation(format!(
            "Agent ID '{agent_id}' already exists."
        )));
    }
    Ok(())
}

/// Generate a 6-character alphanumeric short agent ID.
pub fn generate_short_agent_id() -> String {
    Uuid::new_v4().simple().to_string()[..6].to_string()
}

/// Build a safe fallback `AgentProfileConfig` when `agent.json` is missing or damaged.
pub fn build_fallback_agent_profile_config(
    agent_id: &str,
    workspace_dir: &str,
) -> AgentProfileConfig {
    let display_name = if agent_id == "default" {
        "Default Agent"
    } else {
        agent_id
    };
    AgentProfileConfig::new(agent_id, display_name, workspace_dir)
}
