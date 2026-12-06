//! Foundational pure-Rust types, constants, errors, streaming schemas, and DTOs
//! for QwenPaw.
//!
//! Zero internal workspace dependencies; wire formats match upstream Python
//! Pydantic models byte-for-byte.

#![forbid(unsafe_code)]

pub mod channel;
pub mod chats;
pub mod constants;
pub mod crons;
pub mod errors;
pub mod identifiers;
pub mod schemas;
pub mod usage;

pub use channel::{
    ChannelAddress, ChannelType, ControlRequestBinding, ConversationRef, EventBatchAck,
    IdentityParams, InboundEvent, RejectedEvent, BUILTIN_CHANNEL_TYPES, DEFAULT_CHANNEL,
    RELEASE_TARGET_PLATFORM_TAGS, RELEASE_TARGET_REGISTRY_VERSION,
};
pub use chats::{
    default_chat_groups, is_windows_reserved_name, truncate_chat_name, validate_storage_id,
    BatchArchiveResult, BatchFailure, BatchFailureReason, ChatContextState, ChatGroup,
    ChatGroupCreate, ChatGroupKind, ChatGroupOrderUpdate, ChatGroupUpdate, ChatHistory,
    ChatHistoryMetadata, ChatMessagePage, ChatSpec, ChatUpdate, ChatUserMessage,
    ChatUserMessagePage, ChatsFile, RuntimeSnapshot, SessionSource, TranscriptCursor,
    TranscriptPage, TranscriptUserMessage, TranscriptUserMessagePage, CHAT_NAME_MAX_LENGTH,
    CRON_CHAT_GROUP_ID, DEFAULT_CHAT_GROUP_ID, SUBAGENT_CHAT_GROUP_ID,
};
pub use constants::{
    current_home_dir, normalize_resolved_path, normalize_resolved_path_with, resolve_backup_dir,
    resolve_home_dir_with, resolve_secret_dir, resolve_working_dir, EnvVarLoader, RuntimePaths,
    BUILTIN_QA_AGENT_ID, LEGACY_QA_AGENT_ID, PROJECT_NAME, TRUNCATION_NOTICE_MARKER,
};
pub use crons::{
    crontab_dow_to_name, normalize_cron_5_fields, CronDispatchTargetItem,
    CronDispatchTargetsResponse, CronExecutionRecord, CronExecutionStatus, CronJobRequest,
    CronJobSpec, CronJobState, CronJobView, CronTriggerKind, DispatchMode, DispatchSpec,
    DispatchTarget, DispatchType, JobRuntimeSpec, JobsFile, RepeatEndType, ScheduleSpec,
    ScheduleType, TaskType,
};
pub use errors::{convert_model_exception, ErrorDetail, ErrorEnvelope, QwenPawError, Result};
pub use identifiers::{
    validate_channel_key, validate_digest, validate_digest_default, validate_platform_tag,
    validate_python_abi, ArtifactValidationError, DescriptorValidationError, PathPart,
    PLATFORM_ALIASES,
};
pub use schemas::{
    AgentRequest, AgentResponse, AudioContent, ContentBlock, ContentType, DataContent, Event,
    FileContent, FunctionCall, FunctionCallOutput, ImageContent, Message, MessageType,
    RefusalContent, Role, RunStatus, TextContent, VideoContent,
};
pub use usage::{
    fmt_tokens, ContextUsageSnapshot, TokenUsageByDateModel, TokenUsageByModel, TokenUsageRecord,
    TokenUsageStats, TokenUsageSummary, TurnUsage, UsageEvent, TURN_USAGE_META_KEY,
};
