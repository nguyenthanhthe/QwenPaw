#![forbid(unsafe_code)]
//! Pure-Rust persistence layer for QwenPaw.
//!
//! Provides file-locked JSON chat repositories, the canonical SQLite event store
//! (`PRAGMA application_id = 0x51504345`, `user_version = 1`), transcript and
//! steer storage, inbox/trace/notification/push/replay stores, atomic token usage
//! persistence with buffered flushing, agent statistics, `libgit2`-backed
//! workspace checkpoints, and signed `.tar.gz` backups with SQLite online backup.

pub mod agent_stats;
pub mod backup;
pub mod chat_repo;
pub mod checkpoints;
pub mod event_store;
pub mod inbox;
pub mod io;
pub mod token_usage;
pub mod transcript;

pub use agent_stats::{AgentStatsStore, AgentStatsSummary, ChannelStats, DailyStats, LlmToolDaily};
pub use backup::{
    snapshot_sqlite_db, BackupDetail, BackupJobPhase, BackupJobSnapshot, BackupJobStatus,
    BackupManager, BackupMeta, BackupScope, BackupSource, RestoreSummary, BACKUP_SIGNING_SCHEME,
};
pub use chat_repo::{ChatRepository, JsonChatRepository};
pub use checkpoints::{
    CheckpointEntry, CheckpointRepo, DiffEntry, GcResult, RestorePlan, RestoreResult,
    SnapshotResult,
};
pub use event_store::{
    advance_projection_watermark, initialize_database, validate_database, ContentObject,
    ConversationEventStore, EventRecord, NewEvent, APPLICATION_ID, SCHEMA_VERSION,
};
pub use inbox::{
    ConsolePushMessage, ConsolePushStore, InboxEvent, InboxQuery, InboxStore, InboxTrace,
    InboxTraceStore, NotificationEvent, NotificationStore, ReplayEntry, ReplayStore,
};
pub use token_usage::{TokenUsageBuffer, TokenUsageManager, TokenUsageStorage};
pub use transcript::{SteerEntry, SteerStatus, SteerStore, TranscriptStore, TurnStatus};
