//! Pure-Rust cron scheduler, heartbeat runner, and mail monitor / access-control
//! engine for QwenPaw.
//!
//! Mirrors `src/qwenpaw/app/crons/` and `src/qwenpaw/app/mail/` while staying
//! 100% free of `unsafe` code and forbidden process APIs.

#![forbid(unsafe_code)]

pub mod cron_manager;
pub mod heartbeat;
pub mod jobs_repo;
pub mod mail;

pub use cron_manager::{
    compute_next_run_at, parse_cron_5_fields, parse_timezone, CronManager, DispatchOutcome,
    JobDispatcher, CRON_HISTORY_LIMIT,
};
pub use heartbeat::{
    is_cron_expression, is_within_active_hours, parse_heartbeat_every, ActiveHoursWindow,
    HeartbeatConfig, HeartbeatRunOutcome, HeartbeatSchedule, HeartbeatService, HeartbeatTarget,
    LastDispatchInfo, HEARTBEAT_DEFAULT_EVERY, HEARTBEAT_DEFAULT_TIMEOUT_SECONDS,
    HEARTBEAT_SOURCE_ID,
};
pub use jobs_repo::{JobsRepository, JsonJobsRepository};
pub use mail::{
    build_wake_prompt, extract_message_preview, match_rules, resolve_idle_timeout, rule_matches,
    should_wake_agent, validate_acl_address, AgentMailAcl, MailAccessControl, MailAccessDecision,
    MailAccessPolicy, MailAccessRule, MailMailboxSource, MailMessagePreview, MailMonitorConfig,
    MailMonitorService, MailMonitorStatus, MailPendingEntry, MailPendingMessage, MailPushMode,
    MailUserInfo,
};
