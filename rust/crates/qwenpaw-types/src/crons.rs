//! Scheduled job (`jobs.json`) models and crontab normalization.
//!
//! Mirrors `src/qwenpaw/app/crons/models.py`.

#![forbid(unsafe_code)]

use crate::channel::DEFAULT_CHANNEL;
use crate::errors::{QwenPawError, Result};
use chrono::{DateTime, Utc};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Crontab day-of-week normalization
// ---------------------------------------------------------------------------

fn map_dow_atom(token: &str) -> &str {
    match token {
        "0" | "7" => "sun",
        "1" => "mon",
        "2" => "tue",
        "3" => "wed",
        "4" => "thu",
        "5" => "fri",
        "6" => "sat",
        other => other,
    }
}

fn convert_dow_token(tok: &str) -> String {
    if let Some((base, step)) = tok.rsplit_once('/') {
        return format!("{}/{}", convert_dow_token(base), step);
    }
    if let Some((start, end)) = tok.split_once('-') {
        return format!("{}-{}", map_dow_atom(start), map_dow_atom(end));
    }
    map_dow_atom(tok).to_string()
}

/// Convert the day-of-week field from crontab numbers (`0..=7`) to three-letter
/// English abbreviations (`sun`, `mon`, …, `sat`).
pub fn crontab_dow_to_name(field: &str) -> String {
    if field == "*" {
        return "*".to_string();
    }
    field
        .split(',')
        .map(convert_dow_token)
        .collect::<Vec<_>>()
        .join(",")
}

/// Normalize a 3-, 4-, or 5-field cron expression into canonical 5-field form
/// with named day-of-week values. Rejects 6-field (seconds) or <3-field inputs.
pub fn normalize_cron_5_fields(v: &str) -> Result<String> {
    let parts: Vec<&str> = v.split_whitespace().collect();
    match parts.as_slice() {
        [min, hour, dom, month, dow] => Ok(format!(
            "{min} {hour} {dom} {month} {}",
            crontab_dow_to_name(dow)
        )),
        [hour, dom, month, dow] => Ok(format!(
            "0 {hour} {dom} {month} {}",
            crontab_dow_to_name(dow)
        )),
        [dom, month, dow] => Ok(format!("0 0 {dom} {month} {}", crontab_dow_to_name(dow))),
        _ => Err(QwenPawError::Validation(
            "cron must have 5 fields (or 4/3 fields that can be normalized); seconds not supported"
                .to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleType {
    #[default]
    Cron,
    Once,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepeatEndType {
    Never,
    Until,
    Count,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchType {
    #[default]
    Channel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchMode {
    #[default]
    Stream,
    Final,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskType {
    Text,
    #[default]
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronExecutionStatus {
    Success,
    Error,
    Running,
    Skipped,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronTriggerKind {
    #[default]
    Scheduled,
    Manual,
}

// ---------------------------------------------------------------------------
// ScheduleSpec
// ---------------------------------------------------------------------------

fn default_utc() -> String {
    "UTC".to_string()
}

fn default_channel() -> String {
    DEFAULT_CHANNEL.to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_concurrency() -> u32 {
    1
}

fn default_timeout_seconds() -> u64 {
    120
}

fn default_misfire_grace_seconds() -> u64 {
    600
}

fn default_jobs_version() -> u32 {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleSpec {
    #[serde(rename = "type")]
    pub r#type: ScheduleType,
    pub cron: Option<String>,
    pub run_at: Option<DateTime<Utc>>,
    pub timezone: String,
    pub repeat_every_days: Option<u32>,
    pub repeat_end_type: Option<RepeatEndType>,
    pub repeat_until: Option<DateTime<Utc>>,
    pub repeat_count: Option<u32>,
}

impl ScheduleSpec {
    /// Construct and normalize a recurring cron schedule.
    pub fn cron(expr: impl Into<String>, timezone: impl Into<String>) -> Result<Self> {
        let mut spec = Self {
            r#type: ScheduleType::Cron,
            cron: Some(expr.into()),
            run_at: None,
            timezone: timezone.into(),
            repeat_every_days: None,
            repeat_end_type: None,
            repeat_until: None,
            repeat_count: None,
        };
        spec.validate_and_normalize()?;
        Ok(spec)
    }

    /// Construct a one-shot schedule at `run_at`.
    pub fn once(run_at: DateTime<Utc>, timezone: impl Into<String>) -> Self {
        Self {
            r#type: ScheduleType::Once,
            cron: None,
            run_at: Some(run_at),
            timezone: timezone.into(),
            repeat_every_days: None,
            repeat_end_type: None,
            repeat_until: None,
            repeat_count: None,
        }
    }

    /// Mirror `ScheduleSpec._validate_schedule_type`.
    pub fn validate_and_normalize(&mut self) -> Result<()> {
        if let Some(days) = self.repeat_every_days {
            if days < 1 {
                return Err(QwenPawError::Validation(
                    "repeat_every_days must be >= 1".to_string(),
                ));
            }
        }
        if let Some(count) = self.repeat_count {
            if count < 1 {
                return Err(QwenPawError::Validation(
                    "repeat_count must be >= 1".to_string(),
                ));
            }
        }

        if self.r#type == ScheduleType::Cron {
            let Some(ref raw_cron) = self.cron else {
                return Err(QwenPawError::Validation(
                    "schedule.type is cron but cron is empty".to_string(),
                ));
            };
            if raw_cron.trim().is_empty() {
                return Err(QwenPawError::Validation(
                    "schedule.type is cron but cron is empty".to_string(),
                ));
            }
            self.cron = Some(normalize_cron_5_fields(raw_cron)?);
            self.run_at = None;
            self.repeat_every_days = None;
            self.repeat_end_type = None;
            self.repeat_until = None;
            self.repeat_count = None;
            return Ok(());
        }

        let Some(run_at) = self.run_at else {
            return Err(QwenPawError::Validation(
                "schedule.type is once but run_at is missing".to_string(),
            ));
        };
        self.cron = None;
        if self.repeat_every_days.is_none() {
            self.repeat_end_type = None;
            self.repeat_until = None;
            self.repeat_count = None;
            return Ok(());
        }

        let end_type = self.repeat_end_type.unwrap_or(RepeatEndType::Never);
        self.repeat_end_type = Some(end_type);

        match end_type {
            RepeatEndType::Never => {
                self.repeat_until = None;
                self.repeat_count = None;
            }
            RepeatEndType::Until => {
                let Some(until) = self.repeat_until else {
                    return Err(QwenPawError::Validation(
                        "repeat_end_type is until but repeat_until is missing".to_string(),
                    ));
                };
                if until <= run_at {
                    return Err(QwenPawError::Validation(
                        "repeat_until must be later than run_at (deadline must be after execution time)"
                            .to_string(),
                    ));
                }
                self.repeat_count = None;
            }
            RepeatEndType::Count => {
                if self.repeat_count.is_none() {
                    return Err(QwenPawError::Validation(
                        "repeat_end_type is count but repeat_count is missing".to_string(),
                    ));
                }
                self.repeat_until = None;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct ScheduleSpecWire {
    #[serde(rename = "type", default)]
    r#type: ScheduleType,
    #[serde(default)]
    cron: Option<String>,
    #[serde(default)]
    run_at: Option<DateTime<Utc>>,
    #[serde(default = "default_utc")]
    timezone: String,
    #[serde(default)]
    repeat_every_days: Option<u32>,
    #[serde(default)]
    repeat_end_type: Option<RepeatEndType>,
    #[serde(default)]
    repeat_until: Option<DateTime<Utc>>,
    #[serde(default)]
    repeat_count: Option<u32>,
}

impl<'de> Deserialize<'de> for ScheduleSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ScheduleSpecWire::deserialize(deserializer)?;
        let mut spec = Self {
            r#type: wire.r#type,
            cron: wire.cron,
            run_at: wire.run_at,
            timezone: wire.timezone,
            repeat_every_days: wire.repeat_every_days,
            repeat_end_type: wire.repeat_end_type,
            repeat_until: wire.repeat_until,
            repeat_count: wire.repeat_count,
        };
        spec.validate_and_normalize().map_err(DeError::custom)?;
        Ok(spec)
    }
}

// ---------------------------------------------------------------------------
// Dispatch, Runtime, and Request specs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchTarget {
    pub user_id: String,
    pub session_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DispatchSpec {
    #[serde(rename = "type", default)]
    pub r#type: DispatchType,
    #[serde(default = "default_channel")]
    pub channel: String,
    pub target: DispatchTarget,
    #[serde(default)]
    pub mode: DispatchMode,
    #[serde(default)]
    pub silent: bool,
    #[serde(default)]
    pub meta: BTreeMap<String, Value>,
}

impl DispatchSpec {
    pub fn new(target: DispatchTarget) -> Self {
        Self {
            r#type: DispatchType::Channel,
            channel: default_channel(),
            target,
            mode: DispatchMode::Stream,
            silent: false,
            meta: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobRuntimeSpec {
    pub max_concurrency: u32,
    pub timeout_seconds: u64,
    pub misfire_grace_seconds: u64,
    pub share_session: bool,
    pub tool_safety: bool,
}

impl Default for JobRuntimeSpec {
    fn default() -> Self {
        Self {
            max_concurrency: default_max_concurrency(),
            timeout_seconds: default_timeout_seconds(),
            misfire_grace_seconds: default_misfire_grace_seconds(),
            share_session: false,
            tool_safety: false,
        }
    }
}

#[derive(Deserialize)]
struct JobRuntimeSpecWire {
    #[serde(default = "default_max_concurrency")]
    max_concurrency: u32,
    #[serde(default = "default_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default = "default_misfire_grace_seconds")]
    misfire_grace_seconds: u64,
    #[serde(default)]
    share_session: bool,
    #[serde(default)]
    tool_safety: bool,
}

impl<'de> Deserialize<'de> for JobRuntimeSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = JobRuntimeSpecWire::deserialize(deserializer)?;
        if wire.max_concurrency < 1 {
            return Err(DeError::custom("max_concurrency must be >= 1"));
        }
        if wire.timeout_seconds < 1 {
            return Err(DeError::custom("timeout_seconds must be >= 1"));
        }
        Ok(Self {
            max_concurrency: wire.max_concurrency,
            timeout_seconds: wire.timeout_seconds,
            misfire_grace_seconds: wire.misfire_grace_seconds,
            share_session: wire.share_session,
            tool_safety: wire.tool_safety,
        })
    }
}

/// Passthrough payload to `stream_query` (`ConfigDict(extra="allow")`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CronJobRequest {
    #[serde(default)]
    pub input: Option<Value>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

// ---------------------------------------------------------------------------
// CronJobSpec & JobsFile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CronJobSpec {
    pub id: Option<String>,
    pub name: String,
    pub enabled: bool,
    pub schedule: ScheduleSpec,
    pub task_type: TaskType,
    pub text: Option<String>,
    pub request: Option<CronJobRequest>,
    pub dispatch: DispatchSpec,
    pub save_result_to_inbox: Option<bool>,
    pub runtime: JobRuntimeSpec,
    pub meta: BTreeMap<String, Value>,
}

impl CronJobSpec {
    /// Mirror `CronJobSpec._validate_task_type_fields`.
    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.schedule.validate_and_normalize()?;
        match self.task_type {
            TaskType::Text => {
                let empty = self.text.as_deref().is_none_or(|t| t.trim().is_empty());
                if empty {
                    return Err(QwenPawError::Validation(
                        "task_type is text but text is empty".to_string(),
                    ));
                }
                if self.dispatch.silent {
                    return Err(QwenPawError::Validation(
                        "silent delivery is only supported for agent tasks".to_string(),
                    ));
                }
                self.request = None;
            }
            TaskType::Agent => {
                let Some(ref mut req) = self.request else {
                    return Err(QwenPawError::Validation(
                        "task_type is agent but request is missing".to_string(),
                    ));
                };
                req.user_id = Some(self.dispatch.target.user_id.clone());
                req.session_id = Some(self.dispatch.target.session_id.clone());
            }
        }
        if self.save_result_to_inbox.is_none() {
            self.save_result_to_inbox = Some(
                !(self.task_type == TaskType::Text && self.schedule.r#type == ScheduleType::Cron),
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct CronJobSpecWire {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    schedule: ScheduleSpec,
    #[serde(default)]
    task_type: TaskType,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    request: Option<CronJobRequest>,
    dispatch: DispatchSpec,
    #[serde(default)]
    save_result_to_inbox: Option<bool>,
    #[serde(default)]
    runtime: JobRuntimeSpec,
    #[serde(default)]
    meta: BTreeMap<String, Value>,
}

impl<'de> Deserialize<'de> for CronJobSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = CronJobSpecWire::deserialize(deserializer)?;
        let mut spec = Self {
            id: wire.id,
            name: wire.name,
            enabled: wire.enabled,
            schedule: wire.schedule,
            task_type: wire.task_type,
            text: wire.text,
            request: wire.request,
            dispatch: wire.dispatch,
            save_result_to_inbox: wire.save_result_to_inbox,
            runtime: wire.runtime,
            meta: wire.meta,
        };
        spec.validate_and_normalize().map_err(DeError::custom)?;
        Ok(spec)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobsFile {
    #[serde(default = "default_jobs_version")]
    pub version: u32,
    #[serde(default)]
    pub jobs: Vec<CronJobSpec>,
}

impl Default for JobsFile {
    fn default() -> Self {
        Self {
            version: default_jobs_version(),
            jobs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronJobState {
    #[serde(default)]
    pub next_run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_run_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_status: Option<CronExecutionStatus>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronExecutionRecord {
    pub run_at: DateTime<Utc>,
    pub status: CronExecutionStatus,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub trigger: CronTriggerKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CronJobView {
    pub spec: CronJobSpec,
    #[serde(default)]
    pub state: CronJobState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronDispatchTargetItem {
    pub channel: String,
    pub user_id: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronDispatchTargetsResponse {
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub items: Vec<CronDispatchTargetItem>,
}
