#![forbid(unsafe_code)]
//! Pure-Rust configuration schema, channel configs, agent profiles, timezone
//! detection, normalizers, migrations, and atomic file-locked persistence for QwenPaw.

pub mod agent_profile;
pub mod channels;
pub mod migrations;
pub mod normalizers;
pub mod schema;
pub mod store;
pub mod timezone;

pub use agent_profile::{
    build_fallback_agent_profile_config, generate_short_agent_id, sanitize_agent_id,
    validate_agent_id, AgentProfileConfig, ThinkingLevel,
};
pub use channels::{
    channel_schemas, channel_types, AzureBotConfig, BaseChannelConfig, ChannelConfig,
    ConsoleConfig, DingTalkConfig, DiscordConfig, FeishuConfig, IMessageChannelConfig, MQTTConfig,
    MatrixConfig, MattermostConfig, OneBotConfig, QQConfig, SIPChannelConfig, SlackConfig,
    TelegramConfig, VoiceChannelConfig, WeChatConfig, WecomConfig, XiaoYiConfig, YuanbaoConfig,
};
pub use migrations::{decrypt_config_secrets, encrypt_config_secrets, migrate_raw_config_value};
pub use normalizers::{normalize_channel_fields, strip_trailing_slash, NORMALIZER_MARKER};
pub use schema::{
    ACPAgentConfig, ACPConfig, ActiveHoursConfig, ActiveModelsInfo, AdvisorInterventionConfig,
    AdvisorModeConfig, AgentDefaultsConfig, AgentMailConfig, AgentMailCredential,
    AgentMailPushConfig, AgentMailPushRule, AgentProfileRef, AgentsConfig, AgentsDefaultsConfig,
    AgentsLLMRoutingConfig, AgentsRunningConfig, AutoMemorySearchConfig, AutoTitleConfig,
    BrowserConfig, BuiltinToolConfig, ChannelPluginState, CodingModeConfig, Config,
    ContextCompactConfig, CustomLoopModeConfig, DecisionCompactConfig, DoomLoopConfig,
    DoomLoopStageConfig, EmbeddingModelConfig, FallbackPolicyConfig, FileGuardConfig,
    GateInstanceConfig, GoalLoopModeConfig, HeartbeatConfig, IterationGateConfig, LastApiConfig,
    LastDispatchConfig, LightContextConfig, LlmRoutingConfig, LoopConfig, MCPClientConfig,
    MCPConfig, MCPOAuthConfig, MailConfig, MissionLoopModeConfig, ModelSlotConfig, PlanConfig,
    ReMeLightMemoryConfig, RerankerConfig, RubricGateConfig, RunningConfig, SandboxConfig,
    ScrollContextConfig, SecurityConfig, SkillScannerConfig, SkillScannerWhitelistEntry,
    ThemeConfig, ThemeDarkConfig, ToolGuardConfig, ToolGuardRuleConfig, ToolResultPruningConfig,
    ToolsConfig, VisualCompactConfig,
};
pub use store::ConfigStore;
pub use timezone::{detect_system_timezone, is_valid_timezone, normalize_tz};
