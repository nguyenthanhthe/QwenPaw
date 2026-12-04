//! Heartbeat schedule parsing, active-hours gating, and `HEARTBEAT.md` runner.
//!
//! Mirrors `src/qwenpaw/app/crons/heartbeat.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, NaiveTime, Utc};
use qwenpaw_storage::InboxStore;
use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cron_manager::{parse_cron_5_fields, parse_timezone, JobDispatcher};

/// Default heartbeat interval string (`6h` per `constant.py`).
pub const HEARTBEAT_DEFAULT_EVERY: &str = "6h";
/// Default heartbeat timeout seconds.
pub const HEARTBEAT_DEFAULT_TIMEOUT_SECONDS: u64 = 300;
/// Inbox source ID used for heartbeat events.
pub const HEARTBEAT_SOURCE_ID: &str = "_heartbeat";

/// Parsed heartbeat schedule (either fixed interval in seconds or 5-field cron).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HeartbeatSchedule {
    Interval { seconds: u64 },
    Cron { expression: String },
}

/// Active-hours window (`HH:MM` start and end) in the user's IANA timezone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveHoursWindow {
    pub start: String,
    pub end: String,
}

/// Where heartbeat outputs are routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatTarget {
    #[default]
    Main,
    Last,
    Inbox,
}

impl HeartbeatTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Last => "last",
            Self::Inbox => "inbox",
        }
    }
}

/// Last user-facing channel dispatch target used when `target == HeartbeatTarget::Last`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastDispatchInfo {
    pub channel: String,
    pub user_id: String,
    pub session_id: String,
}

/// Heartbeat configuration matching `HeartbeatConfig` (`timeoutSeconds`/`activeHours` aliases).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_every")]
    pub every: String,
    #[serde(default)]
    pub target: HeartbeatTarget,
    #[serde(
        rename = "timeoutSeconds",
        alias = "timeout_seconds",
        default = "default_timeout"
    )]
    pub timeout_seconds: u64,
    #[serde(rename = "activeHours", alias = "active_hours", default)]
    pub active_hours: Option<ActiveHoursWindow>,
    #[serde(default = "default_tz")]
    pub timezone: String,
}

fn default_every() -> String {
    HEARTBEAT_DEFAULT_EVERY.to_string()
}

fn default_timeout() -> u64 {
    HEARTBEAT_DEFAULT_TIMEOUT_SECONDS
}

fn default_tz() -> String {
    "UTC".to_string()
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            every: default_every(),
            target: HeartbeatTarget::Main,
            timeout_seconds: default_timeout(),
            active_hours: None,
            timezone: default_tz(),
        }
    }
}

/// Outcome of a single `HeartbeatService::run_heartbeat_once` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRunOutcome {
    pub executed: bool,
    pub skipped_reason: Option<String>,
    pub suppressed_ok: bool,
    pub timed_out: bool,
    pub output: Option<String>,
}

/// Return `true` when `every` is a valid 5-field POSIX cron expression.
pub fn is_cron_expression(every: &str) -> bool {
    let parts: Vec<&str> = every.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    static FIELD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static DOW_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let field_re = FIELD_RE.get_or_init(|| Regex::new(r"^[\d\*\-/,]+$").ok());
    let dow_re = DOW_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:[\d\*\-/,]+|(?:mon|tue|wed|thu|fri|sat|sun)(?:-(?:mon|tue|wed|thu|fri|sat|sun))?(?:/\d+)?)$",
        )
        .ok()
    });
    let first_four_ok = field_re
        .as_ref()
        .is_some_and(|re| parts[..4].iter().all(|p| re.is_match(p)));
    let dow_ok = dow_re.as_ref().is_some_and(|re| re.is_match(parts[4]));
    first_four_ok && dow_ok
}

/// Parse a heartbeat schedule string (`"6h"`, `"30m"`, `"1d"`, `"2h30m"`, `"90s"`,
/// or a 5-field cron expression) into a [`HeartbeatSchedule`].
///
/// Mirrors `src/qwenpaw/app/crons/heartbeat.py:parse_heartbeat_every` plus `"Nd"` day support.
pub fn parse_heartbeat_every(every: &str) -> HeartbeatSchedule {
    let trimmed = every.trim();
    if trimmed.is_empty() {
        return HeartbeatSchedule::Interval { seconds: 30 * 60 };
    }
    if is_cron_expression(trimmed) {
        let normalized =
            qwenpaw_types::normalize_cron_5_fields(trimmed).unwrap_or_else(|_| trimmed.to_string());
        return HeartbeatSchedule::Cron {
            expression: normalized,
        };
    }

    static EVERY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = EVERY_RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:(?P<days>\d+)d)?(?:(?P<hours>\d+)h)?(?:(?P<minutes>\d+)m)?(?:(?P<seconds>\d+)s)?$")
            .ok()
    });
    let Some(caps) = re.as_ref().and_then(|r| r.captures(trimmed)) else {
        return HeartbeatSchedule::Interval { seconds: 30 * 60 };
    };
    let get_u64 = |name: &str| -> u64 {
        caps.name(name)
            .and_then(|m| m.as_str().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let total = get_u64("days") * 86_400
        + get_u64("hours") * 3_600
        + get_u64("minutes") * 60
        + get_u64("seconds");
    HeartbeatSchedule::Interval {
        seconds: if total == 0 { 30 * 60 } else { total },
    }
}

fn parse_hh_mm(raw: &str) -> Option<NaiveTime> {
    let mut parts = raw.trim().split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next().map(|m| m.parse().ok()).unwrap_or(Some(0))?;
    NaiveTime::from_hms_opt(hour, minute, 0)
}

/// Return `true` when `now` (converted into IANA timezone `tz`) falls inside `window`
/// (supports wrap-around overnight windows such as `22:00`..`06:00`).
pub fn is_within_active_hours(
    now: DateTime<Utc>,
    window: Option<&ActiveHoursWindow>,
    tz: &str,
) -> bool {
    let Some(win) = window else {
        return true;
    };
    let (Some(start_t), Some(end_t)) = (parse_hh_mm(&win.start), parse_hh_mm(&win.end)) else {
        return true;
    };
    let zone = parse_timezone(tz).unwrap_or(chrono_tz::Tz::UTC);
    let current = now.with_timezone(&zone).time();
    if start_t <= end_t {
        current >= start_t && current <= end_t
    } else {
        current >= start_t || current <= end_t
    }
}

fn is_suppressed_ok(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("HEARTBEAT_OK")
        || trimmed == "Heartbeat task finished successfully."
}

/// Service executing periodic `HEARTBEAT.md` prompts against a [`JobDispatcher`].
#[derive(Clone)]
pub struct HeartbeatService {
    workspace_dir: PathBuf,
    agent_id: String,
    config: HeartbeatConfig,
    dispatcher: Arc<dyn JobDispatcher>,
    inbox: Option<InboxStore>,
    last_dispatch: Option<LastDispatchInfo>,
}

impl std::fmt::Debug for HeartbeatService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeartbeatService")
            .field("agent_id", &self.agent_id)
            .field("workspace_dir", &self.workspace_dir)
            .field("config", &self.config)
            .finish()
    }
}

impl HeartbeatService {
    pub fn new(
        workspace_dir: impl Into<PathBuf>,
        agent_id: impl Into<String>,
        config: HeartbeatConfig,
        dispatcher: Arc<dyn JobDispatcher>,
    ) -> Self {
        Self {
            workspace_dir: workspace_dir.into(),
            agent_id: agent_id.into(),
            config,
            dispatcher,
            inbox: None,
            last_dispatch: None,
        }
    }

    pub fn with_inbox(mut self, inbox: InboxStore) -> Self {
        self.inbox = Some(inbox);
        self
    }

    pub fn with_last_dispatch(mut self, last_dispatch: LastDispatchInfo) -> Self {
        self.last_dispatch = Some(last_dispatch);
        self
    }

    pub fn heartbeat_file_path(&self) -> PathBuf {
        self.workspace_dir.join("HEARTBEAT.md")
    }

    /// Compute the next UTC run time after `now` according to `config.every`.
    pub fn next_run_after(&self, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
        match parse_heartbeat_every(&self.config.every) {
            HeartbeatSchedule::Interval { seconds } => {
                Ok(Some(now + ChronoDuration::seconds(seconds as i64)))
            }
            HeartbeatSchedule::Cron { expression } => {
                let tz = parse_timezone(&self.config.timezone)?;
                let sched = parse_cron_5_fields(&expression)?;
                Ok(sched
                    .after(&now.with_timezone(&tz))
                    .next()
                    .map(|dt| dt.with_timezone(&Utc)))
            }
        }
    }

    /// Run a single heartbeat tick at `now`, reading `HEARTBEAT.md`, checking active hours,
    /// dispatching to `main | last | inbox`, and suppressing `HEARTBEAT_OK` noise.
    pub async fn run_heartbeat_once(&self, now: DateTime<Utc>) -> Result<HeartbeatRunOutcome> {
        if !is_within_active_hours(
            now,
            self.config.active_hours.as_ref(),
            &self.config.timezone,
        ) {
            return Ok(HeartbeatRunOutcome {
                executed: false,
                skipped_reason: Some("outside active hours".to_string()),
                suppressed_ok: false,
                timed_out: false,
                output: None,
            });
        }

        let path = self.heartbeat_file_path();
        if !path.is_file() {
            return Ok(HeartbeatRunOutcome {
                executed: false,
                skipped_reason: Some(format!("no file at {}", path.display())),
                suppressed_ok: false,
                timed_out: false,
                output: None,
            });
        }

        let query = read_text_lossy(&path)?;
        let query_trimmed = query.trim();
        if query_trimmed.is_empty() {
            return Ok(HeartbeatRunOutcome {
                executed: false,
                skipped_reason: Some("empty query file".to_string()),
                suppressed_ok: false,
                timed_out: false,
                output: None,
            });
        }

        let (channel, user_id, session_id) = match (self.config.target, &self.last_dispatch) {
            (HeartbeatTarget::Last, Some(ld))
                if !ld.channel.is_empty()
                    && (!ld.user_id.is_empty() || !ld.session_id.is_empty()) =>
            {
                (
                    Some(ld.channel.as_str()),
                    Some(ld.user_id.as_str()),
                    Some(ld.session_id.as_str()),
                )
            }
            _ => (Some("console"), Some("main"), Some("main")),
        };

        let timeout = Duration::from_secs(self.config.timeout_seconds.max(1));
        let fut = self.dispatcher.dispatch_heartbeat(
            &self.agent_id,
            query_trimmed,
            self.config.target.as_str(),
            channel,
            user_id,
            session_id,
        );

        let mut payload: BTreeMap<String, Value> = BTreeMap::new();
        payload.insert("target".into(), json!(self.config.target.as_str()));
        payload.insert("query_file".into(), json!(path.display().to_string()));

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(outcome)) => {
                let suppressed = is_suppressed_ok(&outcome.summary);
                if self.config.target == HeartbeatTarget::Inbox && !suppressed {
                    if let Some(ref inbox) = self.inbox {
                        let _ = inbox.append_event(
                            Some(&self.agent_id),
                            "heartbeat",
                            Some(HEARTBEAT_SOURCE_ID),
                            "heartbeat_result",
                            "success",
                            "Heartbeat result",
                            outcome.summary.trim(),
                            Some("info"),
                            Some(payload),
                        );
                    }
                }
                Ok(HeartbeatRunOutcome {
                    executed: true,
                    skipped_reason: None,
                    suppressed_ok: suppressed,
                    timed_out: false,
                    output: Some(outcome.summary),
                })
            }
            Ok(Err(err)) => {
                if self.config.target == HeartbeatTarget::Inbox {
                    if let Some(ref inbox) = self.inbox {
                        let _ = inbox.append_event(
                            Some(&self.agent_id),
                            "heartbeat",
                            Some(HEARTBEAT_SOURCE_ID),
                            "heartbeat_error",
                            "error",
                            "Heartbeat execution failed",
                            err.to_string(),
                            Some("error"),
                            Some(payload),
                        );
                    }
                }
                Err(err)
            }
            Err(_) => {
                if self.config.target == HeartbeatTarget::Inbox {
                    if let Some(ref inbox) = self.inbox {
                        let _ = inbox.append_event(
                            Some(&self.agent_id),
                            "heartbeat",
                            Some(HEARTBEAT_SOURCE_ID),
                            "heartbeat_timeout",
                            "error",
                            "Heartbeat timed out",
                            format!(
                                "Heartbeat run timed out after {}s.",
                                self.config.timeout_seconds
                            ),
                            Some("error"),
                            Some(payload),
                        );
                    }
                }
                Ok(HeartbeatRunOutcome {
                    executed: true,
                    skipped_reason: None,
                    suppressed_ok: false,
                    timed_out: true,
                    output: None,
                })
            }
        }
    }
}

fn read_text_lossy(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).map_err(QwenPawError::Io)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
