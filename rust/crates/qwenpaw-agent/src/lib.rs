//! Core pure-Rust agent runtime, prompt builder, slash command registry,
//! context managers, loop modes/gates, chat service, workspace orchestration,
//! multi-agent manager, portability importer, and ACP stdio protocol for QwenPaw.

#![forbid(unsafe_code)]

pub mod acp;
pub mod bridges;
pub mod chat_service;
pub mod commands;
pub mod context;
pub mod loops;
pub mod multi_agent;
pub mod portability;
pub mod prompt;
pub mod react;
pub mod types;
pub mod workspace;

pub use qwenpaw_tools::AgentToolBridge;

pub use acp::{
    build_acp_process_env, extract_prompt_text, AcpAgentCapabilities, AcpContentBlock,
    AcpEventStream, AcpHostedClient, AcpImplementation, AcpMcpCapabilities, AcpMcpNamedValue,
    AcpMcpServerSpec, AcpModelInfo, AcpNewSessionResult, AcpPermissionAdapter,
    AcpPermissionPrompter, AcpPromptRequest, AcpRunTurnRequest, AcpServer, AcpService,
    AcpSessionCapabilities, AcpSessionConfig, AcpSessionInfoEntry, AcpTransientMcpCard,
    AcpTurnExecutor, AcpTurnOutcome, InitializeParams, InitializeResult, PermissionOption,
    RequestPermissionOutcome, RequestPermissionResponse, SessionConfigOptionSelect,
    SessionConfigSelectOption, SessionMcpAdapter, SessionModelState, SuspendedPermission,
    ACP_PROTOCOL_VERSION,
};
pub use bridges::{
    build_memory_store, build_memory_store_with_models, governance_policy_tool_name,
    sync_mcp_tools, sync_mcp_tools_best_effort, AgentMemoryBackendCatalog, AgentWorkspaceEnv,
    GuardCommandPolicyHook, McpSyncReport, McpToolAdapter, ProviderMemoryEmbedder,
    ProviderMemoryReranker, ScannerSkillHook, SecuritySecretResolver, SecurityValueCipher,
};
pub use chat_service::{
    clean_generated_title, find_chat_matches, is_app_owned_chat, resolve_chat_in_config,
    resolve_thinking_preference, session_model_from_meta, session_thinking_from_meta,
    thinking_view, AutoTitleGenerator, ChatResolution, ChatService, ChatSteerState,
    ForkCapabilityView, ProjectDirBinding, ProjectDirInput, ProjectDirsView,
};
pub use commands::{
    build_skill_injection, builtin_command_specs, parse_skill_query, skill_fallback_handler,
    CommandCategory, CommandContext, CommandHandler, CommandOutcome, CommandRuntimeHooks,
    CommandSpec, FallbackHandler, SlashCommandRegistry, QWENPAW_VERSION,
};
pub use context::{
    estimate_message_tokens, estimate_messages_tokens, extract_headline, fts_match_query,
    parse_plain_markdown, redact_secrets, remove_unpaired_tool_messages, strip_headline,
    strip_headline_delta, ContextSummarizer, ContinuationSummary, DecisionAction,
    DecisionCandidate, DecisionCompactionOutcome, DecisionCompactor, DecisionEvaluator,
    EvictionIndex, HeadlineDeltaState, NativeContextManager, OverflowRecoveryReport,
    OverflowRecoveryStage, ScrollCompressStats, ScrollContextManager, ScrollHistoryStore,
    SummaryItem, SummarySource, ToolOutputOffloader, ToolResultPruner,
};
pub use loops::{
    build_default_stop_handler, build_loop_catalog, build_loop_status, compile_loop_mode,
    parse_mission_args, resolve_max_iterations, AdvisorFailureDetector, AdvisorInterventionTracker,
    AdvisorMode, AdvisorModeService, AdvisorSessionState, AdvisorTriggerEvent, CodingMode,
    CompletionRubricGate, ConfiguredGate, CustomLoopMode, DecisionRubricEvaluator, DefaultMode,
    DoomLoopGate, FailureVerdict, FileLoopGate, GateCatalog, GoalBudgetGate, GoalMode,
    GoalRubricGate, GoalSession, GoalTurnGate, IterationGate, MissionGate, MissionLoopConfig,
    MissionMode, MissionPrd, MissionSessionState, MissionStory, ParsedMissionArgs,
    QualitativeRubricGate, TimeoutGate, TokenBudgetGate, ToolCallBudgetGate,
};
pub use multi_agent::{
    group_agent_order, normalized_agent_order, read_profile_description, CreateAgentInput,
    MultiAgentManager, DEFAULT_AGENT_MIGRATED_DESCRIPTION, QA_TEMPLATE_DESCRIPTION,
};
pub use portability::{
    canonical_provider_id, evaluate_compatibility, recover_import_transactions,
    resolve_source_location, select_inventory, CodexProvider, CompatibilityAssetReport,
    CompatibilityReport, CompatibilityZone, ImportAssetResult, ImportAssetState,
    ImportEventSubscription, ImportJobEvent, ImportJobManager, ImportReport, ImportRun,
    ImportSelection, ImportTarget, MigrationAssetPlan, MigrationPlan, MigrationPlanState,
    ProviderImportService, ProviderInventory, QoderProvider, SourceHistoryItem, SourceHistoryKind,
    SourceLocation, SourceMCPServer, SourceMarketplace, SourceMemoryFile, SourceMemoryProject,
    SourcePlugin, SourceScheduledTask, SourceSession, SourceSkill, TransactionJournal,
};
pub use prompt::{
    build_bootstrap_guidance, build_scroll_system_prompt, copy_workspace_md_files,
    default_heartbeat_md, ensure_workspace_md_file, format_multimodal_hint,
    list_system_prompt_files, normalize_agent_language, process_heartbeat_section,
    process_memory_section, strip_yaml_frontmatter, workspace_md_template, AgentPromptBuilder,
    DirectoryContextContributor, DriverPolicyHintContributor, EnvironmentContextContributor,
    ModePromptContributor, MultimodalHintContributor, PromptContributor, PromptManager,
    ProtectedExecutionContractContributor, ScrollContextContributor, SkillsPromptContributor,
    WorkspacePromptFilesContributor, CODING_GUIDELINES, DEFAULT_SYSTEM_PROMPT_FILES,
    DEFAULT_SYS_PROMPT, DRIVER_POLICY_RECHECK_HINT, PROMPT_SEPARATOR,
    PROTECTED_EXECUTION_CONTRACT_PROMPT,
};
pub use react::{
    coerce_tool_arguments, parse_and_coerce_arguments, AgentRuntime, HookAction, ModelFactory,
    ModelResolution, ReactAgent, RoutingChatModel, RuntimeHook, RuntimeHookContext,
    RuntimeHookRegistry, RuntimePhase, SseEnvelope, SteerControl, ToolApprovalHook,
};
pub use types::{
    config_slot_to_provider, default_model_thinking_control, provider_slot_to_config,
    AdvisorInterventionState, AdvisorModeState, AgentEvent, AgentListResponse, AgentMode,
    AgentRuntimeStatus, AgentStartupStatus, AgentSummary, AvailableCommandInfo,
    AvailableCommandsResponse, BackendCatalogEntry, BackendCatalogResponse, CodingModeState,
    CompactionResult, ContextManager, GateCatalogEntry, HistoryArchive, HistoryRecord,
    HistorySearchHit, LoopModeInfo, LoopModeStatus, ModeState, NewHistoryTurn, PreloadedSkill,
    ProjectDirEntry, PromptContext, StopAction, StopGate, StopGateContext, StopHandler,
    StopVerdict, ThinkingView, ToolCallObservation, ViewerSkillSummary,
};
pub use workspace::{
    extract_assistant_text_from_events, normalize_workspace_model_slot, patch_chat_name,
    reload_workspace_memory, BackgroundAgentTaskView, TaskTracker, Workspace,
    RECONNECT_REQUIRED_SSE, REPLAY_END_SSE,
};
