//! Core QwenPaw configuration schema models matching `src/qwenpaw/config/config.py`.

use std::collections::BTreeMap;

use qwenpaw_types::constants::{
    HEARTBEAT_DEFAULT_EVERY, HEARTBEAT_DEFAULT_TARGET, HEARTBEAT_DEFAULT_TIMEOUT_SECONDS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::channels::ChannelConfig;
use crate::timezone::detect_system_timezone;

fn default_true() -> bool {
    true
}
fn default_stdio_buf() -> usize {
    50 * 1024 * 1024
}
fn default_call_title() -> String {
    "call_title".to_string()
}
fn default_start_hour() -> String {
    "08:00".to_string()
}
fn default_end_hour() -> String {
    "22:00".to_string()
}
fn default_hb_every() -> String {
    HEARTBEAT_DEFAULT_EVERY.to_string()
}
fn default_hb_target() -> String {
    HEARTBEAT_DEFAULT_TARGET.to_string()
}
fn default_hb_timeout() -> u32 {
    HEARTBEAT_DEFAULT_TIMEOUT_SECONDS as u32
}

/// Active LLM provider + model slot selector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSlotConfig {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model: String,
}

/// Response/state wrapper for active models (`/api/models/active`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveModelsInfo {
    #[serde(default)]
    pub active_llm: ModelSlotConfig,
}

/// Configuration for one ACP external agent backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ACPAgentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub trusted: bool,
    #[serde(default = "default_call_title")]
    pub tool_parse_mode: String,
    #[serde(default = "default_stdio_buf")]
    pub stdio_buffer_limit_bytes: usize,
}

impl Default for ACPAgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            trusted: true,
            tool_parse_mode: default_call_title(),
            stdio_buffer_limit_bytes: default_stdio_buf(),
        }
    }
}

/// Top-level ACP configuration (`config.acp`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ACPConfig {
    #[serde(default)]
    pub node_path: String,
    #[serde(default)]
    pub agents: BTreeMap<String, ACPAgentConfig>,
}

/// Last known server bind host/port persisted in `config.last_api`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastApiConfig {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

/// Optional active time-of-day window for heartbeat runs (e.g. `08:00`–`22:00`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveHoursConfig {
    #[serde(default = "default_start_hour")]
    pub start: String,
    #[serde(default = "default_end_hour")]
    pub end: String,
}

impl Default for ActiveHoursConfig {
    fn default() -> Self {
        Self {
            start: default_start_hour(),
            end: default_end_hour(),
        }
    }
}

/// Heartbeat scheduler configuration.
///
/// Matches Pydantic `HeartbeatConfig` (`populate_by_name=True`) by serializing
/// `timeoutSeconds` and `activeHours` while accepting both camelCase and snake_case on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_hb_every")]
    pub every: String,
    #[serde(default = "default_hb_target")]
    pub target: String,
    #[serde(
        rename = "timeoutSeconds",
        alias = "timeout_seconds",
        default = "default_hb_timeout"
    )]
    pub timeout_seconds: u32,
    #[serde(rename = "activeHours", alias = "active_hours", default)]
    pub active_hours: Option<ActiveHoursConfig>,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            every: default_hb_every(),
            target: default_hb_target(),
            timeout_seconds: default_hb_timeout(),
            active_hours: None,
        }
    }
}

/// Default settings shared across agents (`config.agents.defaults`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsDefaultsConfig {
    #[serde(default)]
    pub heartbeat: Option<HeartbeatConfig>,
}

/// Alias matching #45 naming.
pub type AgentDefaultsConfig = AgentsDefaultsConfig;

fn default_max_results() -> usize {
    2
}
fn default_openai() -> String {
    "openai".to_string()
}
fn default_embed_dims() -> usize {
    1024
}
fn default_embed_cache() -> usize {
    10_000
}
fn default_embed_max_in() -> usize {
    8192
}
fn default_embed_batch() -> usize {
    10
}
fn default_health_timeout() -> f64 {
    15.0
}
fn default_cand_mult() -> usize {
    3
}
fn default_rerank_timeout() -> f64 {
    10.0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoMemorySearchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_results")]
    pub max_results: usize,
}

impl Default for AutoMemorySearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_results: default_max_results(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingModelConfig {
    #[serde(default = "default_openai")]
    pub backend: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model_name: String,
    #[serde(default = "default_embed_dims")]
    pub dimensions: usize,
    #[serde(default = "default_true")]
    pub enable_cache: bool,
    #[serde(default)]
    pub use_dimensions: bool,
    #[serde(default = "default_embed_cache")]
    pub max_cache_size: usize,
    #[serde(default = "default_embed_max_in")]
    pub max_input_length: usize,
    #[serde(default = "default_embed_batch")]
    pub max_batch_size: usize,
    #[serde(default = "default_health_timeout")]
    pub health_check_timeout: f64,
}

impl Default for EmbeddingModelConfig {
    fn default() -> Self {
        Self {
            backend: default_openai(),
            api_key: String::new(),
            base_url: String::new(),
            model_name: String::new(),
            dimensions: default_embed_dims(),
            enable_cache: true,
            use_dimensions: false,
            max_cache_size: default_embed_cache(),
            max_input_length: default_embed_max_in(),
            max_batch_size: default_embed_batch(),
            health_check_timeout: default_health_timeout(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RerankerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model_name: String,
    #[serde(default = "default_cand_mult")]
    pub candidate_multiplier: usize,
    #[serde(default = "default_rerank_timeout")]
    pub timeout: f64,
}

impl Default for RerankerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key: String::new(),
            base_url: String::new(),
            model_name: String::new(),
            candidate_multiplier: default_cand_mult(),
            timeout: default_rerank_timeout(),
        }
    }
}

fn default_mem_metadata() -> String {
    "mem_metadata".to_string()
}
fn default_mem_session() -> String {
    "mem_session".to_string()
}
fn default_mem_agent() -> String {
    "mem_agent".to_string()
}
fn default_resource() -> String {
    "resource".to_string()
}
fn default_memory_dir() -> String {
    "memory".to_string()
}
fn default_digest_dir() -> String {
    "digest".to_string()
}
fn default_auto_mem_interval() -> Option<u32> {
    Some(5)
}
fn default_dream_cron() -> String {
    "0 23 * * *".to_string()
}
fn default_daily_paper_cron() -> String {
    "0 9 * * *".to_string()
}
fn default_auto_fin_cron() -> String {
    "0 18 * * *".to_string()
}
fn default_auto_fin_topics() -> String {
    "gold,robotics,semiconductors".to_string()
}
fn default_auto_fin_window() -> f64 {
    24.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReMeLightMemoryConfig {
    #[serde(default = "default_mem_metadata")]
    pub metadata_dir: String,
    #[serde(default = "default_mem_session")]
    pub session_dir: String,
    #[serde(default = "default_mem_agent")]
    pub mem_session_dir: String,
    #[serde(default = "default_resource")]
    pub resource_dir: String,
    #[serde(default = "default_memory_dir")]
    pub daily_dir: String,
    #[serde(default = "default_digest_dir")]
    pub digest_dir: String,
    #[serde(default = "default_true")]
    pub auto_memory_inbox_push_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_dream_inbox_push_enabled: bool,
    #[serde(default = "default_true")]
    pub daily_paper_inbox_push_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_fin_inbox_push_enabled: bool,
    #[serde(default = "default_auto_mem_interval")]
    pub auto_memory_interval: Option<u32>,
    #[serde(default)]
    pub auto_memory_include_images: bool,
    #[serde(default)]
    pub auto_memory_generate_tags: bool,
    #[serde(default = "default_true")]
    pub dream_cron_enabled: bool,
    #[serde(default = "default_dream_cron")]
    pub dream_cron: String,
    #[serde(default)]
    pub daily_paper_cron_enabled: bool,
    #[serde(default = "default_daily_paper_cron")]
    pub daily_paper_cron: String,
    #[serde(default)]
    pub daily_paper_use_hf_mirror: bool,
    #[serde(default)]
    pub daily_paper_topics: String,
    #[serde(default)]
    pub auto_fin_cron_enabled: bool,
    #[serde(default = "default_auto_fin_cron")]
    pub auto_fin_cron: String,
    #[serde(default = "default_auto_fin_topics")]
    pub auto_fin_topics: String,
    #[serde(default = "default_auto_fin_window")]
    pub auto_fin_window_hours: f64,
    #[serde(default)]
    pub auto_memory_search_config: AutoMemorySearchConfig,
    #[serde(default)]
    pub embedding_model_config: EmbeddingModelConfig,
    #[serde(default)]
    pub reranker_config: RerankerConfig,
    #[serde(default)]
    pub needs_reindex: bool,
    #[serde(default)]
    pub pending_reindex_embedding_config: Option<EmbeddingModelConfig>,
    #[serde(default = "default_true")]
    pub memory_search_enabled: bool,
}

impl Default for ReMeLightMemoryConfig {
    fn default() -> Self {
        Self {
            metadata_dir: default_mem_metadata(),
            session_dir: default_mem_session(),
            mem_session_dir: default_mem_agent(),
            resource_dir: default_resource(),
            daily_dir: default_memory_dir(),
            digest_dir: default_digest_dir(),
            auto_memory_inbox_push_enabled: true,
            auto_dream_inbox_push_enabled: true,
            daily_paper_inbox_push_enabled: true,
            auto_fin_inbox_push_enabled: true,
            auto_memory_interval: default_auto_mem_interval(),
            auto_memory_include_images: false,
            auto_memory_generate_tags: false,
            dream_cron_enabled: true,
            dream_cron: default_dream_cron(),
            daily_paper_cron_enabled: false,
            daily_paper_cron: default_daily_paper_cron(),
            daily_paper_use_hf_mirror: false,
            daily_paper_topics: String::new(),
            auto_fin_cron_enabled: false,
            auto_fin_cron: default_auto_fin_cron(),
            auto_fin_topics: default_auto_fin_topics(),
            auto_fin_window_hours: default_auto_fin_window(),
            auto_memory_search_config: AutoMemorySearchConfig::default(),
            embedding_model_config: EmbeddingModelConfig::default(),
            reranker_config: RerankerConfig::default(),
            needs_reindex: false,
            pending_reindex_embedding_config: None,
            memory_search_enabled: true,
        }
    }
}

fn default_compact_threshold() -> f64 {
    0.8
}
fn default_reserve_threshold() -> f64 {
    0.1
}
fn default_pruning_recent_n() -> usize {
    2
}
fn default_pruning_old_bytes() -> usize {
    3000
}
fn default_pruning_recent_bytes() -> usize {
    50_000
}
fn default_retention_days() -> u32 {
    30
}
fn default_tool_results_cache() -> String {
    "tool_results".to_string()
}
fn default_exempt_exts() -> Vec<String> {
    vec![".md".to_string()]
}
fn default_exempt_tools() -> Vec<String> {
    vec!["chat_with_agent".to_string()]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextCompactConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compact_threshold")]
    pub compact_threshold_ratio: f64,
    #[serde(default = "default_reserve_threshold")]
    pub reserve_threshold_ratio: f64,
}

impl Default for ContextCompactConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            compact_threshold_ratio: default_compact_threshold(),
            reserve_threshold_ratio: default_reserve_threshold(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResultPruningConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_pruning_recent_n")]
    pub pruning_recent_n: usize,
    #[serde(default = "default_pruning_old_bytes")]
    pub pruning_old_msg_max_bytes: usize,
    #[serde(default = "default_pruning_recent_bytes")]
    pub pruning_recent_msg_max_bytes: usize,
    #[serde(default = "default_retention_days")]
    pub offload_retention_days: u32,
    #[serde(default = "default_tool_results_cache")]
    pub tool_results_cache: String,
    #[serde(default = "default_exempt_exts")]
    pub exempt_file_extensions: Vec<String>,
    #[serde(default = "default_exempt_tools")]
    pub exempt_tool_names: Vec<String>,
}

impl Default for ToolResultPruningConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pruning_recent_n: default_pruning_recent_n(),
            pruning_old_msg_max_bytes: default_pruning_old_bytes(),
            pruning_recent_msg_max_bytes: default_pruning_recent_bytes(),
            offload_retention_days: default_retention_days(),
            tool_results_cache: default_tool_results_cache(),
            exempt_file_extensions: default_exempt_exts(),
            exempt_tool_names: default_exempt_tools(),
        }
    }
}

fn default_history_db() -> String {
    "history.db".to_string()
}
fn default_repl_timeout() -> u32 {
    300
}
fn default_summary_timeout() -> f64 {
    300.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrollContextConfig {
    #[serde(default = "default_history_db")]
    pub db_filename: String,
    #[serde(default = "default_repl_timeout")]
    pub repl_timeout_s: u32,
    #[serde(default = "default_summary_timeout")]
    pub summary_timeout_seconds: f64,
    #[serde(default = "default_retention_days")]
    pub history_retention_days: u32,
    #[serde(default)]
    pub allow_unsandboxed: bool,
    #[serde(default)]
    pub offload_dialog: bool,
}

impl Default for ScrollContextConfig {
    fn default() -> Self {
        Self {
            db_filename: default_history_db(),
            repl_timeout_s: default_repl_timeout(),
            summary_timeout_seconds: default_summary_timeout(),
            history_retention_days: default_retention_days(),
            allow_unsandboxed: false,
            offload_dialog: false,
        }
    }
}

fn default_low() -> String {
    "low".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualCompactConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_low")]
    pub effort: String,
}

impl Default for VisualCompactConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            effort: default_low(),
        }
    }
}

fn default_drop_threshold() -> f64 {
    0.1
}
fn default_preserve_recent() -> usize {
    6
}
fn default_preview_chars() -> usize {
    300
}
fn default_thirty_f64() -> f64 {
    30.0
}
fn default_max_state_tokens() -> usize {
    25_000
}
fn default_max_request_tokens() -> usize {
    30_000
}
fn default_evidence_chars() -> usize {
    2000
}
fn default_max_concurrency_4() -> usize {
    4
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionCompactConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_drop_threshold")]
    pub drop_threshold: f64,
    #[serde(default = "default_preserve_recent")]
    pub preserve_recent_messages: usize,
    #[serde(default = "default_preview_chars")]
    pub preview_chars: usize,
    #[serde(default = "default_thirty_f64")]
    pub total_timeout_seconds: f64,
    #[serde(default = "default_max_state_tokens")]
    pub max_state_tokens: usize,
    #[serde(default = "default_max_request_tokens")]
    pub max_request_tokens: usize,
    #[serde(default = "default_evidence_chars")]
    pub evidence_chars: usize,
    #[serde(default = "default_max_concurrency_4")]
    pub max_concurrency: usize,
}

impl Default for DecisionCompactConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            drop_threshold: default_drop_threshold(),
            preserve_recent_messages: default_preserve_recent(),
            preview_chars: default_preview_chars(),
            total_timeout_seconds: default_thirty_f64(),
            max_state_tokens: default_max_state_tokens(),
            max_request_tokens: default_max_request_tokens(),
            evidence_chars: default_evidence_chars(),
            max_concurrency: default_max_concurrency_4(),
        }
    }
}

fn default_scroll_strategy() -> String {
    "scroll".to_string()
}
fn default_dialog_path() -> String {
    "dialog".to_string()
}
fn default_token_divisor() -> f64 {
    4.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightContextConfig {
    #[serde(default = "default_scroll_strategy")]
    pub strategy: String,
    #[serde(default = "default_dialog_path")]
    pub dialog_path: String,
    #[serde(default = "default_token_divisor")]
    pub token_count_estimate_divisor: f64,
    #[serde(default)]
    pub context_compact_config: ContextCompactConfig,
    #[serde(default)]
    pub tool_result_pruning_config: ToolResultPruningConfig,
    #[serde(default)]
    pub scroll_config: ScrollContextConfig,
    #[serde(default)]
    pub decision_compact_config: DecisionCompactConfig,
    #[serde(default)]
    pub visual_compact_config: VisualCompactConfig,
}

impl Default for LightContextConfig {
    fn default() -> Self {
        Self {
            strategy: default_scroll_strategy(),
            dialog_path: default_dialog_path(),
            token_count_estimate_divisor: default_token_divisor(),
            context_compact_config: ContextCompactConfig::default(),
            tool_result_pruning_config: ToolResultPruningConfig::default(),
            scroll_config: ScrollContextConfig::default(),
            decision_compact_config: DecisionCompactConfig::default(),
            visual_compact_config: VisualCompactConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoTitleConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_thirty_f64")]
    pub timeout_seconds: f64,
}

impl Default for AutoTitleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_seconds: default_thirty_f64(),
        }
    }
}

fn default_modify_prompt() -> String {
    "modify_prompt".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoomLoopStageConfig {
    pub after: u32,
    #[serde(default = "default_modify_prompt")]
    pub action: String,
    #[serde(default)]
    pub prompt: String,
}

fn default_doom_window() -> u32 {
    3
}
fn default_one_f64() -> f64 {
    1.0
}
fn default_doom_stages() -> Vec<DoomLoopStageConfig> {
    vec![
        DoomLoopStageConfig {
            after: 3,
            action: "modify_prompt".to_string(),
            prompt: "[WARNING] Repetitive pattern detected. You are repeating similar actions without progress. Try a completely different approach.".to_string(),
        },
        DoomLoopStageConfig {
            after: 4,
            action: "stop".to_string(),
            prompt: "Doom loop: agent stuck after 4 consecutive repetitions".to_string(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoomLoopConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_doom_window")]
    pub window_size: u32,
    #[serde(default = "default_one_f64")]
    pub similarity_threshold: f64,
    #[serde(default = "default_doom_stages")]
    pub stages: Vec<DoomLoopStageConfig>,
    #[serde(default)]
    pub in_loop_modes: bool,
}

impl Default for DoomLoopConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_size: default_doom_window(),
            similarity_threshold: 1.0,
            stages: default_doom_stages(),
            in_loop_modes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IterationGateConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub max_iterations: Option<u32>,
}

impl Default for IterationGateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_iterations: None,
        }
    }
}

fn default_rubric_prompt() -> String {
    "You did not call any tool in the last turn. If the task is truly complete, confirm it. Otherwise, continue working with tool calls.".to_string()
}
fn default_one_u32() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RubricGateConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub use_decision_model: bool,
    #[serde(default = "default_rubric_prompt")]
    pub prompt: String,
    #[serde(default = "default_one_u32")]
    pub max_interventions: u32,
    #[serde(default)]
    pub in_loop_modes: bool,
}

impl Default for RubricGateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            use_decision_model: false,
            prompt: default_rubric_prompt(),
            max_interventions: 1,
            in_loop_modes: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateInstanceConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub gate_type: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomLoopModeConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub slash_command: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub gates: Vec<GateInstanceConfig>,
}

fn default_twenty_u32() -> u32 {
    20
}
fn default_three_u32() -> u32 {
    3
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalLoopModeConfig {
    #[serde(default = "default_twenty_u32")]
    pub max_iterations: u32,
    #[serde(default)]
    pub max_tokens: i64,
}

impl Default for GoalLoopModeConfig {
    fn default() -> Self {
        Self {
            max_iterations: default_twenty_u32(),
            max_tokens: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissionLoopModeConfig {
    #[serde(default = "default_twenty_u32")]
    pub max_iterations: u32,
    #[serde(default = "default_three_u32")]
    pub max_retries_per_story: u32,
    #[serde(default)]
    pub default_verification_instructions: String,
    #[serde(default)]
    pub default_verify_command: String,
}

impl Default for MissionLoopModeConfig {
    fn default() -> Self {
        Self {
            max_iterations: default_twenty_u32(),
            max_retries_per_story: default_three_u32(),
            default_verification_instructions: String::new(),
            default_verify_command: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LoopConfig {
    #[serde(default)]
    pub iteration: IterationGateConfig,
    #[serde(default)]
    pub doom_loop: DoomLoopConfig,
    #[serde(default)]
    pub rubric: RubricGateConfig,
    #[serde(default)]
    pub goal: GoalLoopModeConfig,
    #[serde(default)]
    pub mission: MissionLoopModeConfig,
    #[serde(default)]
    pub custom_modes: Vec<CustomLoopModeConfig>,
}

fn default_max_iters() -> u32 {
    100
}
fn default_llm_retries() -> u32 {
    3
}
fn default_ten_f64() -> f64 {
    10.0
}
fn default_ten_u32() -> u32 {
    10
}
fn default_qpm() -> u32 {
    600
}
fn default_five_f64() -> f64 {
    5.0
}
fn default_sixty_f64() -> f64 {
    60.0
}
fn default_max_input_length() -> u32 {
    128 * 1024
}
fn default_history_max_len() -> u32 {
    10_000
}
fn default_light() -> String {
    "light".to_string()
}
fn default_remelight() -> String {
    "remelight".to_string()
}

/// Agent runtime execution parameters (`running` on `Config.agents` and `AgentProfileConfig`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentsRunningConfig {
    #[serde(default = "default_max_iters")]
    pub max_iters: u32,
    #[serde(rename = "loop", default)]
    pub loop_config: LoopConfig,
    #[serde(default = "default_true")]
    pub llm_retry_enabled: bool,
    #[serde(default = "default_llm_retries")]
    pub llm_max_retries: u32,
    #[serde(default = "default_one_f64")]
    pub llm_backoff_base: f64,
    #[serde(default = "default_ten_f64")]
    pub llm_backoff_cap: f64,
    #[serde(default = "default_ten_u32")]
    pub llm_max_concurrent: u32,
    #[serde(default = "default_qpm")]
    pub llm_max_qpm: u32,
    #[serde(default = "default_five_f64")]
    pub llm_rate_limit_pause: f64,
    #[serde(default = "default_one_f64")]
    pub llm_rate_limit_jitter: f64,
    #[serde(default = "default_summary_timeout")]
    pub llm_acquire_timeout: f64,
    #[serde(default = "default_sixty_f64")]
    pub shell_command_timeout: f64,
    #[serde(default)]
    pub shell_command_executable: String,
    #[serde(default = "default_max_input_length")]
    pub max_input_length: u32,
    #[serde(default = "default_history_max_len")]
    pub history_max_length: u32,
    #[serde(default = "default_light")]
    pub context_manager_backend: String,
    #[serde(default)]
    pub light_context_config: LightContextConfig,
    #[serde(default)]
    pub auto_title_config: AutoTitleConfig,
    #[serde(default = "default_remelight")]
    pub memory_manager_backend: String,
    #[serde(default)]
    pub memory_backend_configs: BTreeMap<String, BTreeMap<String, Value>>,
    #[serde(default)]
    pub reme_light_memory_config: ReMeLightMemoryConfig,
    #[serde(default = "default_memory_dir")]
    pub daily_memory_dir: String,
    #[serde(default)]
    pub approval_level: Option<String>,
}

impl Default for AgentsRunningConfig {
    fn default() -> Self {
        Self {
            max_iters: default_max_iters(),
            loop_config: LoopConfig::default(),
            llm_retry_enabled: true,
            llm_max_retries: default_llm_retries(),
            llm_backoff_base: 1.0,
            llm_backoff_cap: 10.0,
            llm_max_concurrent: 10,
            llm_max_qpm: 600,
            llm_rate_limit_pause: 5.0,
            llm_rate_limit_jitter: 1.0,
            llm_acquire_timeout: 300.0,
            shell_command_timeout: 60.0,
            shell_command_executable: String::new(),
            max_input_length: default_max_input_length(),
            history_max_length: default_history_max_len(),
            context_manager_backend: default_light(),
            light_context_config: LightContextConfig::default(),
            auto_title_config: AutoTitleConfig::default(),
            memory_manager_backend: default_remelight(),
            memory_backend_configs: BTreeMap::new(),
            reme_light_memory_config: ReMeLightMemoryConfig::default(),
            daily_memory_dir: default_memory_dir(),
            approval_level: None,
        }
    }
}

/// Alias matching #45 naming.
pub type RunningConfig = AgentsRunningConfig;

fn default_local_first() -> String {
    "local_first".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsLLMRoutingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_local_first")]
    pub mode: String,
    #[serde(default)]
    pub local: ModelSlotConfig,
    #[serde(default)]
    pub cloud: Option<ModelSlotConfig>,
}

impl Default for AgentsLLMRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_local_first(),
            local: ModelSlotConfig::default(),
            cloud: None,
        }
    }
}

pub type LlmRoutingConfig = AgentsLLMRoutingConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProfileRef {
    pub id: String,
    pub workspace_dir: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanConfig {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingModeConfig {
    #[serde(default)]
    pub enabled: bool,
}

fn default_four_u32() -> u32 {
    4
}
fn default_max_consults() -> u32 {
    32
}
fn default_off() -> String {
    "off".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisorInterventionConfig {
    #[serde(default = "default_three_u32")]
    pub consecutive_failures: u32,
    #[serde(default = "default_ten_u32")]
    pub window_size: u32,
    #[serde(default = "default_four_u32")]
    pub window_failures: u32,
    #[serde(default)]
    pub cooldown_steps: u32,
    #[serde(default = "default_three_u32")]
    pub max_interventions: u32,
}

impl Default for AdvisorInterventionConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: 3,
            window_size: 10,
            window_failures: 4,
            cooldown_steps: 0,
            max_interventions: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisorModeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub plan_enabled: bool,
    #[serde(default = "default_true")]
    pub followup_enabled: bool,
    #[serde(default = "default_true")]
    pub on_demand_enabled: bool,
    #[serde(default = "default_max_consults")]
    pub max_consults: u32,
    #[serde(default = "default_twenty_u32")]
    pub recent_messages: u32,
    #[serde(default)]
    pub intervention: AdvisorInterventionConfig,
    #[serde(default)]
    pub advisor_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub worker_model: Option<ModelSlotConfig>,
    #[serde(default = "default_off")]
    pub advisor_thinking: String,
}

impl Default for AdvisorModeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            plan_enabled: true,
            followup_enabled: true,
            on_demand_enabled: true,
            max_consults: 32,
            recent_messages: 20,
            intervention: AdvisorInterventionConfig::default(),
            advisor_model: None,
            worker_model: None,
            advisor_thinking: default_off(),
        }
    }
}

fn default_configured() -> String {
    "configured".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackPolicyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_configured")]
    pub target_scope: String,
}

impl Default for FallbackPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            target_scope: default_configured(),
        }
    }
}

fn default_mail_domain() -> String {
    "163.com".to_string()
}
fn default_from() -> String {
    "from".to_string()
}
fn default_notify() -> String {
    "notify".to_string()
}
fn default_mail_poll() -> u32 {
    120
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailCredential {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_mail_domain")]
    pub domain: String,
    #[serde(default)]
    pub auth_code: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub phone_number: String,
    #[serde(default)]
    pub provider: String,
}

impl Default for AgentMailCredential {
    fn default() -> Self {
        Self {
            name: String::new(),
            domain: default_mail_domain(),
            auth_code: String::new(),
            password: String::new(),
            phone_number: String::new(),
            provider: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailPushRule {
    #[serde(default = "default_from")]
    pub field: String,
    #[serde(default)]
    pub contains: String,
    #[serde(default = "default_notify")]
    pub action: String,
    #[serde(default)]
    pub param: String,
}

impl Default for AgentMailPushRule {
    fn default() -> Self {
        Self {
            field: default_from(),
            contains: String::new(),
            action: default_notify(),
            param: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailPushConfig {
    #[serde(default = "default_off")]
    pub mode: String,
    #[serde(default)]
    pub rules: Vec<AgentMailPushRule>,
    #[serde(default = "default_mail_poll")]
    pub poll_interval_seconds: u32,
    #[serde(default)]
    pub access_control_enabled: bool,
}

impl Default for AgentMailPushConfig {
    fn default() -> Self {
        Self {
            mode: default_off(),
            rules: Vec::new(),
            poll_interval_seconds: default_mail_poll(),
            access_control_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailConfig {
    #[serde(default)]
    pub is_new_account: bool,
    #[serde(default)]
    pub credential: AgentMailCredential,
    #[serde(default)]
    pub push: Option<AgentMailPushConfig>,
}

pub type MailConfig = AgentMailConfig;

fn default_agent_id() -> String {
    "default".to_string()
}
fn default_agent_order() -> Vec<String> {
    vec!["default".to_string()]
}
fn default_zh() -> String {
    "zh".to_string()
}
fn default_system_prompt_files() -> Vec<String> {
    vec![
        "AGENTS.md".to_string(),
        "SOUL.md".to_string(),
        "PROFILE.md".to_string(),
    ]
}
fn default_auto() -> String {
    "auto".to_string()
}
fn default_disabled() -> String {
    "disabled".to_string()
}
fn default_whisper_model() -> String {
    "whisper-1".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentsConfig {
    #[serde(default = "default_agent_id")]
    pub active_agent: String,
    #[serde(default = "default_agent_order")]
    pub agent_order: Vec<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, AgentProfileRef>,
    #[serde(default)]
    pub defaults: Option<AgentsDefaultsConfig>,
    #[serde(default)]
    pub running: AgentsRunningConfig,
    #[serde(default)]
    pub llm_routing: AgentsLLMRoutingConfig,
    #[serde(default = "default_zh")]
    pub language: String,
    #[serde(default)]
    pub installed_md_files_language: Option<String>,
    #[serde(default = "default_system_prompt_files")]
    pub system_prompt_files: Vec<String>,
    #[serde(default = "default_auto")]
    pub audio_mode: String,
    #[serde(default = "default_disabled")]
    pub transcription_provider_type: String,
    #[serde(default)]
    pub transcription_provider_id: String,
    #[serde(default = "default_whisper_model")]
    pub transcription_model: String,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            active_agent: default_agent_id(),
            agent_order: default_agent_order(),
            profiles: BTreeMap::new(),
            defaults: None,
            running: AgentsRunningConfig::default(),
            llm_routing: AgentsLLMRoutingConfig::default(),
            language: default_zh(),
            installed_md_files_language: None,
            system_prompt_files: default_system_prompt_files(),
            audio_mode: default_auto(),
            transcription_provider_type: default_disabled(),
            transcription_provider_id: String::new(),
            transcription_model: default_whisper_model(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastDispatchConfig {
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub session_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MCPOAuthConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at: f64,
    #[serde(default)]
    pub token_endpoint: String,
    #[serde(default)]
    pub auth_endpoint: String,
}

fn default_stdio() -> String {
    "stdio".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MCPClientConfig {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_stdio")]
    pub transport: String,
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
    pub oauth: Option<MCPOAuthConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MCPConfig {
    #[serde(default)]
    pub clients: BTreeMap<String, MCPClientConfig>,
    #[serde(default)]
    pub migration_version: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuiltinToolConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub display_to_user: bool,
    #[serde(default)]
    pub async_execution: bool,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub config: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolsConfig {
    #[serde(default)]
    pub builtin_tools: BTreeMap<String, BuiltinToolConfig>,
}

fn default_cmd_inj() -> String {
    "command_injection".to_string()
}
fn default_high() -> String {
    "HIGH".to_string()
}
fn default_auto_denied_rules() -> Vec<String> {
    vec!["SAFETY_CHECKS_DESTRUCTIVE_COMMAND".to_string()]
}
fn default_shell_evasion_checks() -> BTreeMap<String, bool> {
    BTreeMap::from([
        ("backslash_escaped_operators".to_string(), false),
        ("backslash_escaped_whitespace".to_string(), false),
        ("command_substitution".to_string(), false),
        ("comment_quote_desync".to_string(), false),
        ("newlines".to_string(), false),
        ("obfuscated_flags".to_string(), false),
        ("quoted_newline".to_string(), false),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolGuardRuleConfig {
    pub id: String,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub params: Vec<String>,
    #[serde(default = "default_cmd_inj")]
    pub category: String,
    #[serde(default = "default_high")]
    pub severity: String,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub guarded_tools: Option<Vec<String>>,
    #[serde(default)]
    pub denied_tools: Vec<String>,
    #[serde(default = "default_auto_denied_rules")]
    pub auto_denied_rules: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<ToolGuardRuleConfig>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
    #[serde(default = "default_shell_evasion_checks")]
    pub shell_evasion_checks: BTreeMap<String, bool>,
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            guarded_tools: None,
            denied_tools: Vec::new(),
            auto_denied_rules: default_auto_denied_rules(),
            custom_rules: Vec::new(),
            disabled_rules: Vec::new(),
            shell_evasion_checks: default_shell_evasion_checks(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileGuardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sensitive_files: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_preview_outside_workspace: bool,
}

impl Default for FileGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sensitive_files: Vec::new(),
            allow_preview_outside_workspace: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillScannerWhitelistEntry {
    pub skill_name: String,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub added_at: String,
}

fn default_warn() -> String {
    "warn".to_string()
}
fn default_thirty_u32() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillScannerConfig {
    #[serde(default = "default_warn")]
    pub mode: String,
    #[serde(default = "default_thirty_u32")]
    pub timeout: u32,
    #[serde(default)]
    pub whitelist: Vec<SkillScannerWhitelistEntry>,
}

impl Default for SkillScannerConfig {
    fn default() -> Self {
        Self {
            mode: default_warn(),
            timeout: default_thirty_u32(),
            whitelist: Vec::new(),
        }
    }
}

/// Optional standalone sandbox config DTO matching `sandbox/config.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_auto")]
    pub mode: String,
    #[serde(default)]
    pub deny_paths: Vec<String>,
    #[serde(default)]
    pub network_allow: Vec<String>,
    #[serde(default = "default_thirty_u32")]
    pub timeout_seconds: u32,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_auto(),
            deny_paths: Vec::new(),
            network_allow: Vec::new(),
            timeout_seconds: default_thirty_u32(),
        }
    }
}

fn default_loopback_hosts() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "::1".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default)]
    pub tool_guard: ToolGuardConfig,
    #[serde(default)]
    pub file_guard: FileGuardConfig,
    #[serde(default)]
    pub skill_scanner: SkillScannerConfig,
    #[serde(default)]
    pub sandbox_enabled: bool,
    #[serde(default = "default_loopback_hosts")]
    pub allow_no_auth_hosts: Vec<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            tool_guard: ToolGuardConfig::default(),
            file_guard: FileGuardConfig::default(),
            skill_scanner: SkillScannerConfig::default(),
            sandbox_enabled: false,
            allow_no_auth_hosts: default_loopback_hosts(),
            trusted_proxies: Vec::new(),
        }
    }
}

fn default_600_f64() -> f64 {
    600.0
}
fn default_900_f64() -> f64 {
    900.0
}
fn default_120_f64() -> f64 {
    120.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserConfig {
    #[serde(default = "default_true")]
    pub experimental: bool,
    #[serde(default = "default_auto")]
    pub backend: String,
    #[serde(default = "default_auto")]
    pub identity: String,
    #[serde(default)]
    pub cdp_url: Option<String>,
    #[serde(default)]
    pub cdp_port: u16,
    #[serde(default = "default_auto")]
    pub engine: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default = "default_auto")]
    pub headless: String,
    #[serde(default = "default_auto")]
    pub context: String,
    #[serde(default)]
    pub user_data_dir: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub viewport: Option<(u32, u32)>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default = "default_true")]
    pub use_system_default: bool,
    #[serde(default = "default_600_f64")]
    pub idle_ttl_seconds: f64,
    #[serde(default = "default_900_f64")]
    pub session_idle_ttl_seconds: f64,
    #[serde(default = "default_120_f64")]
    pub exec_timeout_seconds: f64,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            experimental: true,
            backend: default_auto(),
            identity: default_auto(),
            cdp_url: None,
            cdp_port: 0,
            engine: default_auto(),
            channel: None,
            executable_path: None,
            headless: default_auto(),
            context: default_auto(),
            user_data_dir: None,
            args: Vec::new(),
            viewport: None,
            proxy: None,
            use_system_default: true,
            idle_ttl_seconds: 600.0,
            session_idle_ttl_seconds: 900.0,
            exec_timeout_seconds: 120.0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeDarkConfig {
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default)]
    pub accent_bg: Option<String>,
    #[serde(default)]
    pub surface: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeConfig {
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default)]
    pub accent_hover: Option<String>,
    #[serde(default)]
    pub accent_bg: Option<String>,
    #[serde(default)]
    pub radius: Option<String>,
    #[serde(default)]
    pub dark: Option<ThemeDarkConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPluginState {
    #[serde(default)]
    pub version: u32,
    #[serde(default = "default_light")]
    pub preset: String,
    #[serde(default)]
    pub legacy_pending: Vec<String>,
    #[serde(default)]
    pub legacy_captured: Vec<String>,
    #[serde(default)]
    pub uninstalled: Vec<String>,
}

impl Default for ChannelPluginState {
    fn default() -> Self {
        Self {
            version: 0,
            preset: default_light(),
            legacy_pending: Vec::new(),
            legacy_captured: Vec::new(),
            uninstalled: Vec::new(),
        }
    }
}

/// Top-level `config.json` model (all 17 canonical fields matching `Config`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub channels: ChannelConfig,
    #[serde(default)]
    pub channel_plugin_state: ChannelPluginState,
    #[serde(default)]
    pub channel_send_timeouts: BTreeMap<String, f64>,
    #[serde(default)]
    pub mcp: MCPConfig,
    #[serde(default)]
    pub tools: ToolsConfig,
    #[serde(default)]
    pub last_api: LastApiConfig,
    #[serde(default)]
    pub agents: AgentsConfig,
    #[serde(default)]
    pub last_dispatch: Option<LastDispatchConfig>,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub acp: ACPConfig,
    #[serde(default)]
    pub browser: BrowserConfig,
    #[serde(default)]
    pub theme: Option<ThemeConfig>,
    #[serde(default = "default_true")]
    pub show_tool_details: bool,
    #[serde(default = "detect_system_timezone")]
    pub user_timezone: String,
    #[serde(default)]
    pub plugins: BTreeMap<String, BTreeMap<String, Value>>,
    #[serde(default)]
    pub local_model_plugin_migrated: bool,
    #[serde(default)]
    pub skill_paths: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            channels: ChannelConfig::default(),
            channel_plugin_state: ChannelPluginState::default(),
            channel_send_timeouts: BTreeMap::new(),
            mcp: MCPConfig::default(),
            tools: ToolsConfig::default(),
            last_api: LastApiConfig::default(),
            agents: AgentsConfig::default(),
            last_dispatch: None,
            security: SecurityConfig::default(),
            acp: ACPConfig::default(),
            browser: BrowserConfig::default(),
            theme: None,
            show_tool_details: true,
            user_timezone: detect_system_timezone(),
            plugins: BTreeMap::new(),
            local_model_plugin_migrated: false,
            skill_paths: Vec::new(),
        }
    }
}
