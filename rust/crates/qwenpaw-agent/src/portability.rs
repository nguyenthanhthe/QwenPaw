//! Selective additive workspace import (`CodexProvider`, `QoderProvider`,
//! `TransactionJournal`, `ProviderImportService`, `ImportJobManager`).
//!
//! Mirrors `src/qwenpaw/portability/` while strictly enforcing additive-only
//! mutations, disabled-by-default staged tools/MCPs/crons, bounded link-free
//! scanning, and cross-platform home discovery (`HOME` + `USERPROFILE`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use qwenpaw_scheduler::{JobsRepository, JsonJobsRepository};
use qwenpaw_skills_mcp::{
    parse_skill_md, McpClientCreateRequest, McpManager, McpTransport, SkillManager,
};
use qwenpaw_storage::{ChatRepository, JsonChatRepository, TranscriptStore, TurnStatus};
use qwenpaw_types::Result;
use qwenpaw_types::{
    normalize_resolved_path, ChatSpec, ContentBlock, CronJobRequest, CronJobSpec, DispatchMode,
    DispatchSpec, DispatchTarget, DispatchType, JobRuntimeSpec, Message, MessageType, QwenPawError,
    Role, RunStatus, ScheduleSpec, TaskType,
};
use qwenpaw_utils::write_json_atomic;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Constants & Limits
// ---------------------------------------------------------------------------

const MAX_SESSIONS: usize = 500;
const MAX_HISTORY_ITEMS: usize = 20_000;
const MAX_SESSION_BYTES: usize = 64 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_INDEX_FILES: usize = 10_000;
const MAX_MEMORY_FILES: usize = 5_000;
const MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
const MAX_SKILL_FILES: usize = 5_000;
const MAX_SKILL_ENTRIES: usize = 6_000;
const MAX_SKILL_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const MAX_TERMINAL_JOBS: usize = 16;
const CHANNEL_CAPACITY: usize = 64;

const CODEX_CURATED_MEMORY_FILES: &[&str] = &["MEMORY.md", "memory_summary.md"];
const CODEX_INTERNAL_MEMORY_FILES: &[&str] = &["raw_memories.md", "phase2_workspace_diff.md"];
const CODEX_BUILTIN_MARKETPLACES: &[&str] = &[
    "openai-bundled",
    "openai-curated",
    "openai-curated-remote",
    "openai-primary-runtime",
];

// ---------------------------------------------------------------------------
// Portability Models
// ---------------------------------------------------------------------------

/// Resolved provider data roots and the evidence used to choose them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub provider_id: String,
    pub data_home: PathBuf,
    #[serde(default = "default_data_home_source")]
    pub data_home_source: String,
    #[serde(default)]
    pub user_data_home: Option<PathBuf>,
    #[serde(default)]
    pub runtime_path: String,
    #[serde(default)]
    pub data_home_exists: bool,
    #[serde(default)]
    pub user_data_home_exists: bool,
}

fn default_data_home_source() -> String {
    "default".to_string()
}

/// One provider-owned Skill that can be staged into QwenPaw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSkill {
    pub source_id: String,
    pub name: String,
    pub directory: PathBuf,
    #[serde(default)]
    pub description: String,
}

/// One external MCP server configuration ready for safe translation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceMCPServer {
    pub source_id: String,
    pub name: String,
    #[serde(default = "default_stdio_transport")]
    pub transport: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub auth_status: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

fn default_stdio_transport() -> String {
    "stdio".to_string()
}

/// One immutable Markdown resource owned by an external memory store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMemoryFile {
    pub source_path: PathBuf,
    pub relative_path: PathBuf,
}

/// Project-scoped external memory resources ready for safe staging.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceMemoryProject {
    pub source_id: String,
    pub project_key: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub files: Vec<SourceMemoryFile>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Third-party plugin Marketplace provenance entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMarketplace {
    pub source_id: String,
    pub name: String,
    #[serde(default)]
    pub source: String,
    #[serde(default = "default_unknown")]
    pub source_type: String,
    #[serde(default)]
    pub ref_name: String,
}

fn default_unknown() -> String {
    "unknown".to_string()
}

/// Enabled external plugin candidate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourcePlugin {
    pub source_id: String,
    pub name: String,
    pub marketplace: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub install_source: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Staged scheduled automation; `enabled` is source provenance, not target authorization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceScheduledTask {
    pub source_id: String,
    pub name: String,
    #[serde(default = "default_unsupported")]
    pub schedule_type: String,
    #[serde(default)]
    pub cron: String,
    #[serde(default)]
    pub run_at: Option<DateTime<Utc>>,
    #[serde(default = "default_utc_tz")]
    pub timezone: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

fn default_unsupported() -> String {
    "unsupported".to_string()
}

fn default_utc_tz() -> String {
    "UTC".to_string()
}

/// Kind of normalized historical conversation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceHistoryKind {
    #[default]
    User,
    Message,
    Reasoning,
    ToolCall,
    ToolOutput,
}

/// Normalized conversation history item extracted from Codex/Qoder logs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceHistoryItem {
    pub kind: SourceHistoryKind,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub item_id: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub data: BTreeMap<String, Value>,
}

/// Provider-neutral external conversation ready for materialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceSession {
    pub source_id: String,
    #[serde(default = "default_session_title")]
    pub title: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub history: Vec<SourceHistoryItem>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

fn default_session_title() -> String {
    "Imported conversation".to_string()
}

/// Bounded, read-only inventory returned by a migration provider scanner.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderInventory {
    #[serde(default, alias = "source_id")]
    pub provider_id: String,
    #[serde(default)]
    pub provider_name: String,
    #[serde(default)]
    pub detected: bool,
    #[serde(default)]
    pub locator: String,
    #[serde(default)]
    pub sessions: Vec<SourceSession>,
    #[serde(default)]
    pub ignored_session_ids: Vec<String>,
    #[serde(default)]
    pub skills: Vec<SourceSkill>,
    #[serde(default)]
    pub mcp_servers: Vec<SourceMCPServer>,
    #[serde(default)]
    pub memory_projects: Vec<SourceMemoryProject>,
    #[serde(default)]
    pub marketplaces: Vec<SourceMarketplace>,
    #[serde(default)]
    pub plugins: Vec<SourcePlugin>,
    #[serde(default)]
    pub scheduled_tasks: Vec<SourceScheduledTask>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Per-asset lifecycle states exposed by the Console import workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportAssetState {
    #[default]
    Pending,
    Repairing,
    Ready,
    Failed,
    Succeeded,
    Existing,
}

/// User-selected subset of one provider inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSelection {
    #[serde(default = "default_true")]
    pub sessions: bool,
    #[serde(default)]
    pub memory: Vec<String>,
    #[serde(default)]
    pub cron: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub mcp: Vec<String>,
    #[serde(default)]
    pub plugins: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for ImportSelection {
    fn default() -> Self {
        Self {
            sessions: true,
            memory: Vec::new(),
            cron: Vec::new(),
            skills: Vec::new(),
            mcp: Vec::new(),
            plugins: Vec::new(),
        }
    }
}

impl ImportSelection {
    /// Validate that no asset list contains duplicate `source_id` entries.
    pub fn validate(&self) -> Result<()> {
        for (field, values) in [
            ("memory", &self.memory),
            ("cron", &self.cron),
            ("skills", &self.skills),
            ("mcp", &self.mcp),
            ("plugins", &self.plugins),
        ] {
            let unique: HashSet<&str> = values.iter().map(String::as_str).collect();
            if unique.len() != values.len() {
                return Err(QwenPawError::Validation(format!(
                    "duplicate {field} selection"
                )));
            }
        }
        Ok(())
    }

    pub fn has_any_selected(&self) -> bool {
        self.sessions
            || !self.memory.is_empty()
            || !self.cron.is_empty()
            || !self.skills.is_empty()
            || !self.mcp.is_empty()
            || !self.plugins.is_empty()
    }

    pub fn has_tool_selection(&self) -> bool {
        !self.memory.is_empty()
            || !self.cron.is_empty()
            || !self.skills.is_empty()
            || !self.mcp.is_empty()
            || !self.plugins.is_empty()
    }
}

/// Stable per-asset result used by the Console and `ImportReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportAssetResult {
    pub asset_type: String,
    pub source_id: String,
    pub name: String,
    #[serde(default)]
    pub state: ImportAssetState,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub requires_sessions: bool,
    #[serde(default)]
    pub blocked_reason: String,
}

/// One selectable asset in a dry-run migration plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAssetPlan {
    pub asset_type: String,
    pub source_id: String,
    pub name: String,
    #[serde(default)]
    pub requires_sessions: bool,
    #[serde(default)]
    pub blocked_reason: String,
}

/// Lifecycle state of a persisted [`MigrationPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPlanState {
    #[default]
    Ready,
    Applying,
    Applied,
    RolledBack,
    Failed,
}

/// Persisted dry-run plan verified via fingerprints before applying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub plan_id: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub source: String,
    pub agent_id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub asset_fingerprints: BTreeMap<String, String>,
    #[serde(default)]
    pub actions: Vec<MigrationAssetPlan>,
    #[serde(default)]
    pub state: MigrationPlanState,
}

fn default_schema_version() -> String {
    "1".to_string()
}

/// Compatibility classification zone for staged external assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityZone {
    Migrate,
    #[default]
    Repair,
    FailedSafe,
}

/// Per-asset compatibility check finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityAssetReport {
    pub asset_key: String,
    pub asset_type: String,
    pub source_id: String,
    pub name: String,
    pub zone: CompatibilityZone,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Compatibility summary generated prior to or alongside import application.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub migration_id: String,
    pub source: String,
    #[serde(default)]
    pub assets: Vec<CompatibilityAssetReport>,
    #[serde(default)]
    pub summary_markdown: String,
    #[serde(default)]
    pub migrate_count: usize,
    #[serde(default)]
    pub repair_count: usize,
    #[serde(default)]
    pub failed_safe_count: usize,
}

/// Complete report returned by [`ProviderImportService::apply_selection`] /
/// [`ProviderImportService::apply_inventory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub migration_id: String,
    pub plan_id: String,
    pub source: String,
    pub agent_id: String,
    #[serde(default)]
    pub imported_sessions: Vec<String>,
    #[serde(default)]
    pub skipped_sessions: Vec<String>,
    #[serde(default)]
    pub archived_ignored_sessions: Vec<String>,
    #[serde(default)]
    pub assets: Vec<ImportAssetResult>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub compatibility: CompatibilityReport,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Cross-platform Source Locators (HOME + USERPROFILE)
// ---------------------------------------------------------------------------

/// Normalize provider aliases (`codex`, `openai-codex` -> `codex`; `qoder` -> `qoder`).
pub fn canonical_provider_id(source: &str) -> Result<&'static str> {
    match source.trim().to_ascii_lowercase().as_str() {
        "codex" | "openai-codex" => Ok("codex"),
        "qoder" => Ok("qoder"),
        _ => Err(QwenPawError::Validation(format!(
            "Unsupported import source {source:?}. Supported providers: codex, qoder."
        ))),
    }
}

/// Resolve the current user's home directory cross-platform using `HOME`, then
/// `USERPROFILE`, then `HOMEDRIVE` + `HOMEPATH`.
pub fn resolve_user_home_from_env(environ: &BTreeMap<String, String>) -> Option<PathBuf> {
    if let Some(home) = environ
        .get("HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(home));
    }
    if let Some(up) = environ
        .get("USERPROFILE")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(up));
    }
    let drive = environ.get("HOMEDRIVE").map(|s| s.trim()).unwrap_or("");
    let path = environ.get("HOMEPATH").map(|s| s.trim()).unwrap_or("");
    if !drive.is_empty() || !path.is_empty() {
        return Some(PathBuf::from(format!("{drive}{path}")));
    }
    None
}

fn collect_process_env() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

fn expand_tilde_with_home(raw: &str, home: Option<&Path>) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = home {
            return h.to_path_buf();
        }
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(h) = home {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Compute Qoder's platform-specific `User` data directory.
pub fn default_qoder_user_data_with_env(
    home: &Path,
    platform_os: &str,
    environ: &BTreeMap<String, String>,
) -> PathBuf {
    if let Some(configured) = environ
        .get("QODER_USER_DATA_HOME")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return expand_tilde_with_home(configured, Some(home));
    }
    match platform_os {
        "macos" | "darwin" => home
            .join("Library")
            .join("Application Support")
            .join("Qoder")
            .join("User"),
        "windows" | "win32" => {
            let base = environ
                .get("APPDATA")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData").join("Roaming"));
            base.join("Qoder").join("User")
        }
        _ => {
            let base = environ
                .get("XDG_CONFIG_HOME")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            base.join("Qoder").join("User")
        }
    }
}

/// Locate a provider's data roots using process environment variables.
pub fn resolve_source_location(
    source: &str,
    source_home: Option<&Path>,
    user_home: Option<&Path>,
) -> Result<SourceLocation> {
    let environ = collect_process_env();
    resolve_source_location_with_env(
        source,
        source_home,
        user_home,
        &environ,
        std::env::consts::OS,
    )
}

/// Deterministic, thread-safe variant of [`resolve_source_location`] accepting an explicit env map.
pub fn resolve_source_location_with_env(
    source: &str,
    source_home: Option<&Path>,
    user_home: Option<&Path>,
    environ: &BTreeMap<String, String>,
    platform_os: &str,
) -> Result<SourceLocation> {
    let provider_id = canonical_provider_id(source)?;
    let home = user_home
        .map(PathBuf::from)
        .or_else(|| resolve_user_home_from_env(environ))
        .unwrap_or_else(std::env::temp_dir);

    let (env_var, default_dir) = if provider_id == "codex" {
        ("CODEX_HOME", ".codex")
    } else {
        ("QODER_HOME", ".qoder")
    };

    let (data_home, data_home_source) = if let Some(explicit) = source_home {
        (explicit.to_path_buf(), "explicit".to_string())
    } else if let Some(val) = environ
        .get(env_var)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        (
            expand_tilde_with_home(val, Some(&home)),
            format!("environment:{env_var}"),
        )
    } else {
        (home.join(default_dir), "platform_default".to_string())
    };

    if !data_home.is_absolute() {
        return Err(QwenPawError::Validation(format!(
            "Source data directory must be absolute: {}",
            data_home.display()
        )));
    }

    if provider_id == "codex" {
        return Ok(SourceLocation {
            provider_id: provider_id.to_string(),
            data_home_exists: data_home.is_dir(),
            data_home,
            data_home_source,
            user_data_home: None,
            runtime_path: String::new(),
            user_data_home_exists: false,
        });
    }

    let user_data = default_qoder_user_data_with_env(&home, platform_os, environ);
    if !user_data.is_absolute() {
        return Err(QwenPawError::Validation(format!(
            "Qoder User data directory must be absolute: {}",
            user_data.display()
        )));
    }

    Ok(SourceLocation {
        provider_id: provider_id.to_string(),
        data_home_exists: data_home.is_dir(),
        data_home,
        data_home_source,
        user_data_home_exists: user_data.is_dir(),
        user_data_home: Some(user_data),
        runtime_path: String::new(),
    })
}

// ---------------------------------------------------------------------------
// Safety & Redaction Helpers (compatibility_safety.py parity)
// ---------------------------------------------------------------------------

struct SafetyRegexes {
    secret_name: Regex,
    secret_assignment: Regex,
    secret_value: Regex,
    secret_flag: Regex,
    uri_userinfo: Regex,
    auth_header: Regex,
    webhook_path: Regex,
}

fn safety_regexes() -> &'static SafetyRegexes {
    static REGEXES: OnceLock<SafetyRegexes> = OnceLock::new();
    REGEXES.get_or_init(|| SafetyRegexes {
        secret_name: Regex::new(
            r"(?i)(?:api[-_]?key|access[-_]?token|auth(?:orization)?|cookie|credential|license[-_]?key|pass(?:word|wd)?|private[-_]?key|secret|token)",
        )
        .expect("valid secret_name regex"),
        secret_assignment: Regex::new(
            r"(?i)(?:api[-_]?key|access[-_]?token|auth(?:orization)?|cookie|credential|license[-_]?key|pass(?:word|wd)?|private[-_]?key|secret|token)\s*[:=]\s*[^\s,;]+",
        )
        .expect("valid secret_assignment regex"),
        secret_value: Regex::new(
            r"(?i)\b(?:sk|gh[pousr]|glpat|xox[baprs]|pat)[-_][A-Za-z0-9_-]{12,}\b|\bAKIA[0-9A-Z]{16}\b",
        )
        .expect("valid secret_value regex"),
        secret_flag: Regex::new(
            r"(?i)^(?:--?(?:api[-_]?key|key|license[-_]?key|password|passwd|pass|secret|token|auth|credential)|-p)(?:=.+|.+)?$",
        )
        .expect("valid secret_flag regex"),
        uri_userinfo: Regex::new(r"(?i)(?:[a-z][a-z0-9+.-]*:)?//[^\s/@:]+:[^\s/@]+@")
            .expect("valid uri_userinfo regex"),
        auth_header: Regex::new(r"(?i)^[A-Za-z0-9-]*(?:auth|token|key)[A-Za-z0-9-]*\s*:")
            .expect("valid auth_header regex"),
        webhook_path: Regex::new(
            r"(?i)^https://(?:hooks\.slack\.com/services/|(?:canary\.)?discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)",
        )
        .expect("valid webhook_path regex"),
    })
}

/// Remove inline credentials from diagnostic text before persisting or emitting.
pub fn redact_sensitive_text(value: &str, limit: usize) -> String {
    let rx = safety_regexes();
    let bounded: String = value.chars().take(limit).collect();
    let step1 = rx.secret_assignment.replace_all(&bounded, "<redacted>");
    let step2 = rx.secret_value.replace_all(&step1, "<redacted>");
    let step3 = rx.uri_userinfo.replace_all(&step2, "//<redacted>@");
    step3.into_owned()
}

/// Detect unsafe inline credentials in an MCP server's command, args, URL, or cwd.
pub fn mcp_inline_secret_risks(
    command: &str,
    args: &[String],
    url: &str,
    cwd: &str,
) -> Vec<String> {
    let rx = safety_regexes();
    let mut risks = Vec::new();
    let mut push_unique = |label: &str| {
        if !risks.iter().any(|r| r == label) {
            risks.push(label.to_string());
        }
    };

    if rx.secret_assignment.is_match(command)
        || rx.secret_value.is_match(command)
        || rx.uri_userinfo.is_match(command)
    {
        push_unique("command");
    }

    let mut arg_risk = false;
    for (idx, item) in args.iter().enumerate() {
        let stripped = item.trim();
        if rx.secret_assignment.is_match(stripped)
            || rx.secret_value.is_match(stripped)
            || rx.uri_userinfo.is_match(stripped)
            || rx.auth_header.is_match(stripped)
            || rx.webhook_path.is_match(stripped)
            || rx.secret_flag.is_match(stripped)
        {
            arg_risk = true;
            break;
        }
        let normalized = stripped.trim_start_matches('-').replace('_', "-");
        if rx.secret_name.is_match(&normalized)
            && normalized
                .eq_ignore_ascii_case(rx.secret_name.find(&normalized).map_or("", |m| m.as_str()))
            && args
                .get(idx + 1)
                .is_some_and(|next| !next.trim().is_empty())
        {
            arg_risk = true;
            break;
        }
    }
    if arg_risk {
        push_unique("args");
    }

    if !url.trim().is_empty() {
        match reqwest::Url::parse(url.trim()) {
            Ok(parsed) => {
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    push_unique("url_userinfo");
                }
                if parsed.query().is_some() {
                    push_unique("url_query");
                }
                if parsed.fragment().is_some() || rx.webhook_path.is_match(url.trim()) {
                    push_unique("url_path_or_fragment");
                }
            }
            Err(_) => push_unique("url"),
        }
    }

    if rx.secret_assignment.is_match(cwd) || rx.secret_value.is_match(cwd) {
        push_unique("cwd");
    }

    risks
}

// ---------------------------------------------------------------------------
// Link-free Safe File Helpers
// ---------------------------------------------------------------------------

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(QwenPawError::Validation(format!(
            "portable source is not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() as usize > max_bytes {
        return Err(QwenPawError::Validation(format!(
            "portable source exceeds byte safety limit: {}",
            path.display()
        )));
    }
    let data = fs::read(path)?;
    if data.len() > max_bytes {
        return Err(QwenPawError::Validation(format!(
            "portable source exceeds byte safety limit: {}",
            path.display()
        )));
    }
    Ok(data)
}

fn collect_files_recursive(
    root: &Path,
    ext_filter: Option<&str>,
    max_files: usize,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.is_dir() || is_symlink(root) {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if out.len() >= max_files {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file() {
                let matched = match ext_filter {
                    Some(ext) => child
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case(ext)),
                    None => true,
                };
                if matched {
                    out.push(child);
                }
            }
        }
    }
    out
}

fn collect_skill_md_files(root: &Path, max_files: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !root.is_dir() || is_symlink(root) {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if out.len() >= max_files {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(child);
            } else if meta.is_file()
                && child.file_name().and_then(|n| n.to_str()) == Some("SKILL.md")
            {
                out.push(child);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Deterministic UUIDv5 & Identifiers
// ---------------------------------------------------------------------------

/// URL namespace UUID from RFC 4122 (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`).
const UUID_NAMESPACE_URL: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

fn deterministic_uuid5(name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(UUID_NAMESPACE_URL);
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

pub fn imported_job_id(provider_id: &str, source_id: &str) -> String {
    deterministic_uuid5(&format!("qwenpaw:scheduled-task:{provider_id}:{source_id}"))
}

pub fn imported_chat_id(provider_id: &str, source_id: &str) -> String {
    deterministic_uuid5(&format!("qwenpaw:{provider_id}:{source_id}"))
}

pub fn imported_session_key(provider_id: &str, source_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_id.as_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    let short = &hex_digest[..24];
    format!("import:{provider_id}:{short}")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_valid_plan_id(plan_id: &str) -> bool {
    let Some(rest) = plan_id.strip_prefix("plan-") else {
        return false;
    };
    rest.len() == 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_job_id(job_id: &str) -> bool {
    let Some(rest) = job_id.strip_prefix("import-") else {
        return false;
    };
    rest.len() == 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// Lightweight Pure-Rust TOML Parser (for Codex config.toml & automation.toml)
// ---------------------------------------------------------------------------

fn strip_toml_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_double {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            out.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                out.push(ch);
            }
            '\'' => {
                in_single = true;
                out.push(ch);
            }
            '#' => break,
            _ => out.push(ch),
        }
    }
    out
}

fn split_toml_items(inner: &str, sep: char) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth_sq = 0usize;
    let mut depth_brace = 0usize;

    for ch in inner.chars() {
        if in_double {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            cur.push(ch);
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '[' => {
                depth_sq += 1;
                cur.push(ch);
            }
            ']' => {
                depth_sq = depth_sq.saturating_sub(1);
                cur.push(ch);
            }
            '{' => {
                depth_brace += 1;
                cur.push(ch);
            }
            '}' => {
                depth_brace = depth_brace.saturating_sub(1);
                cur.push(ch);
            }
            c if c == sep && depth_sq == 0 && depth_brace == 0 => {
                if !cur.trim().is_empty() {
                    items.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        items.push(cur.trim().to_string());
    }
    items
}

fn split_toml_key_path(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if in_double {
            if escaped {
                cur.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '.' => {
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    parts.push(trimmed);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        parts.push(trimmed);
    }
    parts
}

fn parse_toml_value(raw: &str) -> Value {
    let s = raw.trim();
    if s == "true" {
        return Value::Bool(true);
    }
    if s == "false" {
        return Value::Bool(false);
    }
    if let Some(inner) = s
        .strip_prefix("\"\"\"")
        .and_then(|v| v.strip_suffix("\"\"\""))
    {
        return Value::String(inner.trim_start_matches(['\r', '\n']).to_string());
    }
    if let Some(inner) = s.strip_prefix("'''").and_then(|v| v.strip_suffix("'''")) {
        return Value::String(inner.trim_start_matches(['\r', '\n']).to_string());
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        if let Ok(decoded) = serde_json::from_str::<String>(s) {
            return Value::String(decoded);
        }
        return Value::String(s[1..s.len() - 1].to_string());
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Value::String(s[1..s.len() - 1].to_string());
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let items = split_toml_items(inner, ',')
            .into_iter()
            .map(|item| parse_toml_value(&item))
            .collect();
        return Value::Array(items);
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let mut map = serde_json::Map::new();
        for item in split_toml_items(inner, ',') {
            if let Some((k, v)) = item.split_once('=') {
                let parts = split_toml_key_path(k);
                insert_nested_value(&mut map, &parts, parse_toml_value(v));
            }
        }
        return Value::Object(map);
    }
    let clean_num = s.replace('_', "");
    if let Ok(i) = clean_num.parse::<i64>() {
        return json!(i);
    }
    if let Ok(f) = clean_num.parse::<f64>() {
        if f.is_finite() {
            return json!(f);
        }
    }
    Value::String(s.to_string())
}

fn insert_nested_value(root: &mut serde_json::Map<String, Value>, path: &[String], val: Value) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        root.insert(first.clone(), val);
        return;
    }
    let child = root
        .entry(first.clone())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !child.is_object() {
        *child = Value::Object(serde_json::Map::new());
    }
    if let Some(obj) = child.as_object_mut() {
        insert_nested_value(obj, rest, val);
    }
}

fn parse_toml_table(text: &str) -> Value {
    let mut root = serde_json::Map::new();
    let mut current_section: Vec<String> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let cleaned = strip_toml_comment(lines[idx]);
        let trimmed = cleaned.trim();
        idx += 1;
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && !trimmed.starts_with("[[") {
            let header = &trimmed[1..trimmed.len() - 1];
            current_section = split_toml_key_path(header);
            // Ensure section table exists even if empty.
            let mut cursor = &mut root;
            for seg in &current_section {
                let entry = cursor
                    .entry(seg.clone())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if !entry.is_object() {
                    *entry = Value::Object(serde_json::Map::new());
                }
                cursor = entry.as_object_mut().expect("object ensured");
            }
            continue;
        }

        let Some((raw_key, raw_val_start)) = split_key_eq_val(trimmed) else {
            continue;
        };
        let mut combined_val = raw_val_start.trim().to_string();
        // Accumulate multiline arrays or multiline strings cleanly.
        while needs_more_toml_lines(&combined_val) && idx < lines.len() {
            let next_line = if combined_val.starts_with("\"\"\"") || combined_val.starts_with("'''")
            {
                lines[idx].to_string()
            } else {
                strip_toml_comment(lines[idx])
            };
            idx += 1;
            combined_val.push('\n');
            combined_val.push_str(next_line.trim());
        }

        let mut full_path = current_section.clone();
        full_path.extend(split_toml_key_path(raw_key));
        insert_nested_value(&mut root, &full_path, parse_toml_value(&combined_val));
    }

    Value::Object(root)
}

fn split_key_eq_val(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '=' => return Some((&line[..i], &line[i + 1..])),
            _ => {}
        }
    }
    None
}

fn needs_more_toml_lines(val: &str) -> bool {
    let t = val.trim();
    if t.starts_with("\"\"\"") && !t[3..].contains("\"\"\"") {
        return true;
    }
    if t.starts_with("'''") && !t[3..].contains("'''") {
        return true;
    }
    if t.starts_with('[') && !t.ends_with(']') {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Datetime & Schedule Normalization Helpers
// ---------------------------------------------------------------------------

fn parse_datetime_any(val: Option<&Value>) -> Option<DateTime<Utc>> {
    let val = val?;
    if let Some(num) = val.as_i64() {
        let secs = if num.abs() >= 100_000_000_000 {
            num / 1000
        } else {
            num
        };
        return DateTime::<Utc>::from_timestamp(secs, 0);
    }
    if let Some(num) = val.as_f64() {
        if !num.is_finite() {
            return None;
        }
        let secs = if num.abs() >= 100_000_000_000.0 {
            num / 1000.0
        } else {
            num
        };
        let whole = secs.trunc() as i64;
        let nanos = ((secs.fract().abs()) * 1_000_000_000.0) as u32;
        return DateTime::<Utc>::from_timestamp(whole, nanos);
    }
    let s = val.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(digits) = s.parse::<i64>() {
        let secs = if digits.abs() >= 100_000_000_000 {
            digits / 1000
        } else {
            digits
        };
        return DateTime::<Utc>::from_timestamp(secs, 0);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&s.replace('Z', "+00:00")) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&naive));
    }
    None
}

fn valid_iana_timezone(tz: &str) -> bool {
    !tz.trim().is_empty() && tz.trim().parse::<Tz>().is_ok()
}

fn rrule_to_cron(raw: &str) -> (String, String, String) {
    let mut rule_text = String::new();
    let mut tz_hint = String::new();
    let mut has_dtstart = false;
    for raw_line in raw.replace("\r\n", "\n").lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("DTSTART") {
            has_dtstart = true;
            continue;
        }
        if upper.starts_with("RRULE:") {
            rule_text = line[6..].trim().to_string();
            continue;
        }
        if upper.contains("FREQ=") && rule_text.is_empty() {
            rule_text = line.to_string();
            continue;
        }
    }
    if has_dtstart {
        return (
            String::new(),
            tz_hint,
            "DTSTART-anchored RRULE cannot be represented exactly by a QwenPaw recurring cron schedule"
                .to_string(),
        );
    }
    if rule_text.is_empty() {
        return (String::new(), tz_hint, "RRULE is empty".to_string());
    }

    let mut params = BTreeMap::new();
    for part in rule_text.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            return (
                String::new(),
                tz_hint,
                "RRULE contains a malformed field".to_string(),
            );
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim().to_string();
        if key == "TZID" {
            tz_hint = val;
        } else {
            params.insert(key, val.to_ascii_uppercase());
        }
    }

    let freq = params.get("FREQ").map(String::as_str).unwrap_or("");
    let interval: i64 = params
        .get("INTERVAL")
        .map(|s| s.parse::<i64>().unwrap_or(0))
        .unwrap_or(1);
    if interval < 1 {
        return (
            String::new(),
            tz_hint,
            "RRULE INTERVAL must be positive".to_string(),
        );
    }

    match freq {
        "MINUTELY" => {
            if interval != 1 {
                return (
                    String::new(),
                    tz_hint,
                    format!("MINUTELY INTERVAL={interval} has no reliable phase anchor"),
                );
            }
            ("* * * * *".to_string(), tz_hint, String::new())
        }
        "HOURLY" => {
            if interval != 1 {
                return (
                    String::new(),
                    tz_hint,
                    format!("HOURLY INTERVAL={interval} has no reliable phase anchor"),
                );
            }
            let minute = params.get("BYMINUTE").map(String::as_str).unwrap_or("0");
            let Some(min_csv) = parse_csv_range(minute, 0, 59) else {
                return (
                    String::new(),
                    tz_hint,
                    "HOURLY RRULE has an invalid BYMINUTE".to_string(),
                );
            };
            (format!("{min_csv} * * * *"), tz_hint, String::new())
        }
        "DAILY" | "WEEKLY" => {
            if interval != 1 {
                return (
                    String::new(),
                    tz_hint,
                    format!("{freq} INTERVAL={interval} is not cron-equivalent"),
                );
            }
            let Some(hour_csv) = params.get("BYHOUR").and_then(|s| parse_csv_range(s, 0, 23))
            else {
                return (
                    String::new(),
                    tz_hint,
                    format!("{freq} RRULE needs valid BYHOUR and BYMINUTE"),
                );
            };
            let Some(min_csv) = params
                .get("BYMINUTE")
                .and_then(|s| parse_csv_range(s, 0, 59))
            else {
                return (
                    String::new(),
                    tz_hint,
                    format!("{freq} RRULE needs valid BYHOUR and BYMINUTE"),
                );
            };
            let mut dow = "*".to_string();
            if let Some(raw_days) = params.get("BYDAY") {
                let mut mapped = Vec::new();
                for token in raw_days.split(',') {
                    let day = match token.trim() {
                        "MO" => "mon",
                        "TU" => "tue",
                        "WE" => "wed",
                        "TH" => "thu",
                        "FR" => "fri",
                        "SA" => "sat",
                        "SU" => "sun",
                        _ => {
                            return (
                                String::new(),
                                tz_hint,
                                "RRULE BYDAY contains an ordinal or invalid weekday".to_string(),
                            );
                        }
                    };
                    if !mapped.contains(&day) {
                        mapped.push(day);
                    }
                }
                dow = mapped.join(",");
            } else if freq == "WEEKLY" {
                return (
                    String::new(),
                    tz_hint,
                    "WEEKLY RRULE needs BYDAY".to_string(),
                );
            }
            (
                format!("{min_csv} {hour_csv} * * {dow}"),
                tz_hint,
                String::new(),
            )
        }
        other => (
            String::new(),
            tz_hint,
            format!(
                "RRULE frequency {} is unsupported",
                if other.is_empty() { "<missing>" } else { other }
            ),
        ),
    }
}

fn parse_csv_range(raw: &str, min: u32, max: u32) -> Option<String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        let n: u32 = trimmed.parse().ok()?;
        if n < min || n > max {
            return None;
        }
        let s = n.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join(","))
    }
}

// ---------------------------------------------------------------------------
// CodexProvider
// ---------------------------------------------------------------------------

/// Scanner and locator for Codex (`~/.codex` or custom `CODEX_HOME`).
#[derive(Debug, Clone)]
pub struct CodexProvider {
    pub codex_home: PathBuf,
    pub home_dir: Option<PathBuf>,
    pub workspace_skills_dir: Option<PathBuf>,
}

impl CodexProvider {
    pub fn new(codex_home: impl Into<PathBuf>) -> Self {
        Self {
            codex_home: codex_home.into(),
            home_dir: None,
            workspace_skills_dir: None,
        }
    }

    pub fn with_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.home_dir = Some(home.into());
        self
    }

    pub fn with_workspace_skills_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.workspace_skills_dir = Some(dir.into());
        self
    }

    pub fn discover_default() -> Result<Self> {
        let loc = resolve_source_location("codex", None, None)?;
        let env = collect_process_env();
        Ok(Self {
            codex_home: loc.data_home,
            home_dir: resolve_user_home_from_env(&env),
            workspace_skills_dir: None,
        })
    }

    pub fn scan(&self) -> Result<ProviderInventory> {
        self.scan_with_options(true, MAX_SESSIONS)
    }

    pub fn scan_with_options(
        &self,
        include_sessions: bool,
        limit: usize,
    ) -> Result<ProviderInventory> {
        let mut warnings = Vec::new();
        let config_val = self.read_config_toml();

        let (marketplaces, plugins) = self.discover_plugins(&config_val);
        let skills = self.discover_skills(&plugins);
        let mut mcp_servers = self.discover_config_mcps(&config_val);
        let plugin_mcps = self.discover_plugin_mcps(&plugins, &mut warnings);
        let existing_mcp_names: HashSet<String> =
            mcp_servers.iter().map(|m| m.name.clone()).collect();
        for server in plugin_mcps {
            if !existing_mcp_names.contains(&server.name) {
                mcp_servers.push(server);
            }
        }
        let (memory_projects, mem_warnings) = self.discover_memory();
        warnings.extend(mem_warnings);

        let (scheduled_tasks, task_warnings, automation_run_thread_ids) =
            self.discover_scheduled_tasks();
        warnings.extend(task_warnings);

        let (sessions, mut ignored_session_ids, sess_warnings) = if include_sessions {
            self.discover_sessions(limit, &automation_run_thread_ids)
        } else {
            (
                Vec::new(),
                automation_run_thread_ids.into_iter().collect(),
                Vec::new(),
            )
        };
        ignored_session_ids.sort();
        ignored_session_ids.dedup();
        warnings.extend(sess_warnings);

        let detected = self.codex_home.is_dir()
            && (!sessions.is_empty()
                || !memory_projects.is_empty()
                || !skills.is_empty()
                || !mcp_servers.is_empty()
                || !plugins.is_empty()
                || !marketplaces.is_empty()
                || !ignored_session_ids.is_empty()
                || !scheduled_tasks.is_empty());

        if !detected {
            if !self.codex_home.is_dir() {
                warnings.push("Codex data directory was not found.".to_string());
            }
            return Ok(ProviderInventory {
                provider_id: "codex".to_string(),
                provider_name: "Codex".to_string(),
                detected: false,
                locator: self.codex_home.to_string_lossy().into_owned(),
                warnings,
                ..ProviderInventory::default()
            });
        }

        if !skills.is_empty() {
            warnings.push(format!(
                "Copied {} Codex Skill candidate(s) in the disabled state.",
                skills.len()
            ));
        }
        if !mcp_servers.is_empty() {
            warnings.push(format!(
                "Prepared {} Codex MCP server(s) as disabled QwenPaw MCP clients.",
                mcp_servers.len()
            ));
        }
        if !scheduled_tasks.is_empty() {
            warnings.push(format!(
                "Prepared {} Codex automation(s) as disabled QwenPaw Agent jobs.",
                scheduled_tasks.len()
            ));
        }

        Ok(ProviderInventory {
            provider_id: "codex".to_string(),
            provider_name: "Codex".to_string(),
            detected: true,
            locator: self.codex_home.to_string_lossy().into_owned(),
            sessions,
            ignored_session_ids,
            skills,
            mcp_servers,
            memory_projects,
            marketplaces,
            plugins,
            scheduled_tasks,
            warnings,
        })
    }

    fn read_config_toml(&self) -> Value {
        let path = self.codex_home.join("config.toml");
        let Ok(bytes) = read_regular_file_bounded(&path, MAX_CONFIG_BYTES) else {
            return json!({});
        };
        let Ok(text) = String::from_utf8(bytes) else {
            return json!({});
        };
        parse_toml_table(&text)
    }

    fn discover_plugins(&self, config: &Value) -> (Vec<SourceMarketplace>, Vec<SourcePlugin>) {
        let plugin_cfg = config.get("plugins").and_then(Value::as_object);
        let mkt_cfg = config.get("marketplaces").and_then(Value::as_object);
        let mut enabled_ids: Vec<String> = Vec::new();

        if let Some(map) = plugin_cfg {
            for (plugin_id, val) in map {
                let enabled = match val {
                    Value::Bool(b) => *b,
                    Value::Object(o) => o.get("enabled").and_then(Value::as_bool).unwrap_or(false),
                    _ => false,
                };
                if enabled && plugin_id.contains('@') {
                    enabled_ids.push(plugin_id.clone());
                }
            }
        }

        let cache_root = self.codex_home.join("plugins").join("cache");
        let mut remote_ids = HashSet::new();
        if cache_root.is_dir() && !is_symlink(&cache_root) {
            for file in collect_files_recursive(&cache_root, Some("json"), 2000) {
                if file.file_name().and_then(|n| n.to_str())
                    == Some(".codex-remote-plugin-install.json")
                {
                    if let (Some(name_dir), Some(mkt_dir)) = (
                        file.parent()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str()),
                        file.parent()
                            .and_then(|p| p.parent())
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str()),
                    ) {
                        let pid = format!("{name_dir}@{mkt_dir}");
                        remote_ids.insert(pid.clone());
                        if !enabled_ids.contains(&pid) {
                            enabled_ids.push(pid);
                        }
                    }
                }
            }
        }

        let marketplace_names: BTreeSet<String> = enabled_ids
            .iter()
            .filter_map(|id| id.rsplit_once('@').map(|(_, m)| m.to_string()))
            .collect();

        let mut marketplaces = Vec::new();
        let mut resolved_roots = HashMap::new();
        for name in marketplace_names {
            let raw = mkt_cfg
                .and_then(|m| m.get(&name))
                .and_then(Value::as_object);
            let (source_type, source, ref_name) = if let Some(obj) = raw {
                let st = obj
                    .get("source_type")
                    .or_else(|| obj.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let mut src = obj
                    .get("source")
                    .or_else(|| obj.get("path"))
                    .or_else(|| obj.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !src.is_empty() && matches!(st.as_str(), "directory" | "local" | "path") {
                    let p = PathBuf::from(&src);
                    let joined = if p.is_absolute() {
                        p
                    } else {
                        self.codex_home.join(p)
                    };
                    if let Ok(canon) = fs::canonicalize(&joined).map(normalize_resolved_path) {
                        src = canon.to_string_lossy().into_owned();
                    }
                }
                let r = obj
                    .get("ref")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                (st, src, r)
            } else {
                let st = if CODEX_BUILTIN_MARKETPLACES.contains(&name.as_str()) {
                    "builtin".to_string()
                } else {
                    "unknown".to_string()
                };
                (st, String::new(), String::new())
            };

            if !source.is_empty() {
                let p = PathBuf::from(&source);
                if p.is_dir() {
                    if let Ok(canon) = fs::canonicalize(&p).map(normalize_resolved_path) {
                        resolved_roots.insert(name.clone(), canon);
                    }
                }
            }

            marketplaces.push(SourceMarketplace {
                source_id: format!("codex:{name}"),
                name,
                source,
                source_type,
                ref_name,
            });
        }

        enabled_ids.sort();
        let mut plugins = Vec::new();
        for pid in enabled_ids {
            let Some((source_name_str, marketplace_str)) = pid.rsplit_once('@') else {
                continue;
            };
            let source_name = source_name_str.to_string();
            let marketplace = marketplace_str.to_string();
            let (version, display_name, cached_source, cached_manifest) =
                read_codex_cached_plugin(&cache_root, &marketplace, &source_name);
            let mut metadata = BTreeMap::new();
            metadata.insert("source_manifest".to_string(), json!("codex"));
            metadata.insert(
                "remote_install".to_string(),
                json!(remote_ids.contains(&pid)),
            );
            if let Some(ref cs) = cached_source {
                metadata.insert(
                    "install_path".to_string(),
                    json!(cs.to_string_lossy().as_ref()),
                );
                if codex_content_bundle(cs, &cached_manifest) {
                    metadata.insert("adapter".to_string(), json!("codex_content_v1"));
                }
            }
            let install_source = resolved_roots
                .get(&marketplace)
                .map(|root| resolve_qwen_plugin_source(root, &source_name))
                .unwrap_or_default();

            plugins.push(SourcePlugin {
                source_id: pid,
                name: if display_name.is_empty() {
                    source_name
                } else {
                    display_name
                },
                marketplace,
                version,
                install_source,
                metadata,
            });
        }

        (marketplaces, plugins)
    }

    fn discover_skills(&self, plugins: &[SourcePlugin]) -> Vec<SourceSkill> {
        let mut roots = vec![
            self.codex_home.join("skills"),
            self.codex_home.join("plugins").join("cache"),
        ];
        if let Some(ref home) = self.home_dir {
            roots.push(home.join(".agents").join("skills"));
        }

        let plugin_roots: Vec<PathBuf> = plugins
            .iter()
            .filter_map(|p| p.metadata.get("install_path").and_then(Value::as_str))
            .filter_map(|s| fs::canonicalize(s).ok().map(normalize_resolved_path))
            .collect();

        let ws_skills = self
            .workspace_skills_dir
            .as_ref()
            .and_then(|d| fs::canonicalize(d).ok().map(normalize_resolved_path));

        let mut skills = Vec::new();
        let mut seen = HashSet::new();
        for root in roots {
            for skill_md in collect_skill_md_files(&root, 500) {
                let Some(parent) = skill_md.parent() else {
                    continue;
                };
                if is_symlink(parent) {
                    continue;
                }
                let Ok(dir) = fs::canonicalize(parent).map(normalize_resolved_path) else {
                    continue;
                };
                if !seen.insert(dir.clone()) {
                    continue;
                }
                if ws_skills.as_ref().is_some_and(|ws| dir.starts_with(ws)) {
                    continue;
                }
                if plugin_roots.iter().any(|pr| dir.starts_with(pr)) {
                    continue;
                }
                let fallback_name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("skill")
                    .to_string();
                let (name, description) = match fs::read_to_string(&skill_md)
                    .ok()
                    .and_then(|raw| parse_skill_md(&raw).ok())
                {
                    Some((fm, _)) => (fm.name.unwrap_or(fallback_name), fm.description),
                    None => (fallback_name, String::new()),
                };
                skills.push(SourceSkill {
                    source_id: dir.to_string_lossy().into_owned(),
                    name,
                    directory: dir,
                    description,
                });
            }
        }
        skills
    }

    fn discover_config_mcps(&self, config: &Value) -> Vec<SourceMCPServer> {
        let mut servers = Vec::new();
        let Some(mcp_tbl) = config.get("mcp_servers").and_then(Value::as_object) else {
            return servers;
        };
        for (name, raw) in mcp_tbl {
            let Some(obj) = raw.as_object() else {
                continue;
            };
            let command = obj
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let url = obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let raw_type = obj
                .get("type")
                .or_else(|| obj.get("transport"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let transport = if !command.is_empty() {
                "stdio".to_string()
            } else if raw_type == "sse" {
                "sse".to_string()
            } else if !url.is_empty() {
                "streamable_http".to_string()
            } else {
                continue;
            };
            let args: Vec<String> = obj
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let mut env = extract_string_map(obj.get("env"));
            if let Some(vars) = obj.get("env_vars").and_then(Value::as_array) {
                for var in vars.iter().filter_map(Value::as_str) {
                    if !var.is_empty() {
                        env.entry(var.to_string())
                            .or_insert_with(|| format!("${{{var}}}"));
                    }
                }
            }
            let mut headers =
                extract_string_map(obj.get("http_headers").or_else(|| obj.get("headers")));
            if let Some(env_hdrs) = obj.get("env_http_headers").and_then(Value::as_object) {
                for (hdr, var) in env_hdrs {
                    if let Some(v) = var.as_str().filter(|s| !s.is_empty()) {
                        headers
                            .entry(hdr.clone())
                            .or_insert_with(|| format!("${{{v}}}"));
                    }
                }
            }
            if let Some(bearer) = obj
                .get("bearer_token_env_var")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                headers
                    .entry("Authorization".to_string())
                    .or_insert_with(|| format!("Bearer ${{{bearer}}}"));
            }
            let cwd = obj
                .get("cwd")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let enabled = obj
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    !obj.get("disabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                });
            let runtime_bound = is_codex_runtime_bound(&command, &args, &cwd);

            let mut metadata = BTreeMap::new();
            metadata.insert("source_enabled".to_string(), json!(enabled));
            metadata.insert("source_runtime_bound".to_string(), json!(runtime_bound));

            servers.push(SourceMCPServer {
                source_id: name.clone(),
                name: name.clone(),
                transport,
                enabled,
                command,
                args,
                env,
                cwd,
                url,
                headers,
                auth_status: if !obj
                    .get("bearer_token_env_var")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                {
                    "reauthorize".to_string()
                } else {
                    String::new()
                },
                metadata,
            });
        }
        servers
    }

    fn discover_plugin_mcps(
        &self,
        plugins: &[SourcePlugin],
        warnings: &mut Vec<String>,
    ) -> Vec<SourceMCPServer> {
        let mut servers = Vec::new();
        for plugin in plugins {
            let Some(install_path) = plugin.metadata.get("install_path").and_then(Value::as_str)
            else {
                continue;
            };
            let root = PathBuf::from(install_path);
            let mut records: Option<serde_json::Map<String, Value>> = None;
            for manifest_rel in [".codex-plugin/plugin.json", ".claude-plugin/plugin.json"] {
                if let Some(Value::Object(m)) = read_json_bounded(&root.join(manifest_rel)) {
                    if let Some(Value::Object(rec)) = m.get("mcpServers") {
                        records = Some(rec.clone());
                        break;
                    }
                    if let Some(Value::String(rel)) = m.get("mcpServers") {
                        let p = Path::new(rel);
                        if p.is_absolute()
                            || p.components().any(|c| matches!(c, Component::ParentDir))
                        {
                            warnings.push(format!(
                                "Codex plugin {:?} has an unsafe MCP path.",
                                plugin.name
                            ));
                        } else if let Some(Value::Object(cfg)) = read_json_bounded(&root.join(p)) {
                            if let Some(Value::Object(rec)) = cfg.get("mcpServers") {
                                records = Some(rec.clone());
                                break;
                            }
                        }
                    }
                }
            }
            if records.is_none() {
                for fname in [".mcp.json", "mcp.json"] {
                    if let Some(Value::Object(cfg)) = read_json_bounded(&root.join(fname)) {
                        if let Some(Value::Object(rec)) = cfg.get("mcpServers") {
                            records = Some(rec.clone());
                            break;
                        }
                    }
                }
            }
            if let Some(rec) = records {
                let (mut found, mut w) = parse_mcp_servers_map(
                    &rec,
                    &format!("codex:plugin-mcp:{}", plugin.source_id),
                    "codex_plugin_mcp_json",
                    "Codex",
                    ".codex/plugins/cache",
                );
                for s in &mut found {
                    s.metadata
                        .insert("source_plugin".to_string(), json!(plugin.source_id));
                    if s.transport == "stdio" {
                        let raw_cwd = rec
                            .get(&s.name)
                            .and_then(|v| v.get("cwd"))
                            .and_then(Value::as_str)
                            .unwrap_or(".");
                        if !Path::new(raw_cwd).is_absolute() {
                            s.cwd.clear();
                            s.metadata
                                .insert("source_plugin_relative_cwd".to_string(), json!(raw_cwd));
                        }
                    }
                }
                warnings.append(&mut w);
                servers.extend(found);
            }
        }
        servers
    }

    fn discover_memory(&self) -> (Vec<SourceMemoryProject>, Vec<String>) {
        let mut projects = Vec::new();
        let mut warnings = Vec::new();
        let memories_root = self.codex_home.join("memories");
        if !memories_root.is_dir() || is_symlink(&memories_root) {
            return (projects, warnings);
        }

        let mut internal_residue = Vec::new();
        for name in CODEX_INTERNAL_MEMORY_FILES {
            let p = memories_root.join(name);
            if !is_symlink(&p) && p.is_file() {
                internal_residue.push((*name).to_string());
            }
        }
        if !internal_residue.is_empty() {
            warnings.push(format!(
                "Ignored Codex memory pipeline artifacts: {}.",
                internal_residue.join(", ")
            ));
        }

        let mut global_files = Vec::new();
        for name in CODEX_CURATED_MEMORY_FILES {
            let p = memories_root.join(name);
            if !is_symlink(&p) && p.is_file() {
                if let Ok(canon) = fs::canonicalize(&p).map(normalize_resolved_path) {
                    global_files.push(SourceMemoryFile {
                        source_path: canon,
                        relative_path: PathBuf::from(name),
                    });
                }
            }
        }
        if !global_files.is_empty() {
            let mut metadata = BTreeMap::new();
            metadata.insert("layout".to_string(), json!("codex_global_memory"));
            metadata.insert(
                "ignored_internal_files".to_string(),
                json!(internal_residue),
            );
            projects.push(SourceMemoryProject {
                source_id: "codex:global".to_string(),
                project_key: "global".to_string(),
                cwd: String::new(),
                files: global_files,
                metadata,
            });
        } else {
            let notes_root = memories_root
                .join("extensions")
                .join("ad_hoc")
                .join("notes");
            let note_files = collect_markdown_memory_files(&notes_root);
            if !note_files.is_empty() {
                let mut metadata = BTreeMap::new();
                metadata.insert("layout".to_string(), json!("codex_ad_hoc_notes"));
                projects.push(SourceMemoryProject {
                    source_id: "codex:ad-hoc".to_string(),
                    project_key: "ad-hoc-notes".to_string(),
                    cwd: String::new(),
                    files: note_files,
                    metadata,
                });
            }
        }

        let extensions_root = memories_root.join("extensions");
        if extensions_root.is_dir() && !is_symlink(&extensions_root) {
            if let Ok(ext_rd) = fs::read_dir(&extensions_root) {
                let mut ext_dirs: Vec<PathBuf> = ext_rd.flatten().map(|e| e.path()).collect();
                ext_dirs.sort();
                for ext_dir in ext_dirs {
                    if is_symlink(&ext_dir) || !ext_dir.is_dir() {
                        continue;
                    }
                    let Some(ext_name) = ext_dir.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let resources = ext_dir.join("resources");
                    if is_symlink(&resources) || !resources.is_dir() {
                        continue;
                    }
                    let Ok(proj_rd) = fs::read_dir(&resources) else {
                        continue;
                    };
                    let mut proj_dirs: Vec<PathBuf> = proj_rd.flatten().map(|e| e.path()).collect();
                    proj_dirs.sort();
                    for proj_dir in proj_dirs {
                        if is_symlink(&proj_dir) || !proj_dir.is_dir() {
                            continue;
                        }
                        let Some(proj_name) = proj_dir.file_name().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        let files = collect_markdown_memory_files(&proj_dir);
                        if files.is_empty() {
                            continue;
                        }
                        let cwd = read_json_bounded(&proj_dir.join("scope.json"))
                            .and_then(|v| v.get("cwd").and_then(Value::as_str).map(str::to_string))
                            .unwrap_or_default();
                        let mut metadata = BTreeMap::new();
                        metadata.insert("layout".to_string(), json!("codex_extension_resource"));
                        metadata.insert("extension".to_string(), json!(ext_name));
                        metadata.insert("source_project_key".to_string(), json!(proj_name));
                        projects.push(SourceMemoryProject {
                            source_id: format!("codex:extension:{ext_name}:{proj_name}"),
                            project_key: format!("{ext_name}-{proj_name}"),
                            cwd,
                            files,
                            metadata,
                        });
                    }
                }
            }
        }

        (projects, warnings)
    }

    fn discover_scheduled_tasks(&self) -> (Vec<SourceScheduledTask>, Vec<String>, HashSet<String>) {
        let mut warnings = Vec::new();
        let mut tasks = Vec::new();
        let mut run_thread_ids = HashSet::new();
        let mut seen_ids = HashSet::new();

        // 1. Read project roots from `.codex-global-state.json`.
        let mut project_roots: HashMap<String, Vec<String>> = HashMap::new();
        if let Some(Value::Object(state)) =
            read_json_bounded(&self.codex_home.join(".codex-global-state.json"))
        {
            if let Some(Value::Object(local_projs)) = state.get("local-projects") {
                for (key, val) in local_projs {
                    let Some(obj) = val.as_object() else {
                        continue;
                    };
                    let pid = obj
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or(key.as_str())
                        .trim()
                        .to_string();
                    if pid.is_empty() {
                        continue;
                    }
                    if let Some(arr) = obj.get("rootPaths").and_then(Value::as_array) {
                        let roots: Vec<String> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !roots.is_empty() {
                            project_roots.insert(pid, roots);
                        }
                    }
                }
            }
        }

        // 2. Scan TOML automations (`automations/*/automation.toml`).
        let automations_dir = self.codex_home.join("automations");
        if automations_dir.is_dir() && !is_symlink(&automations_dir) {
            if let Ok(rd) = fs::read_dir(&automations_dir) {
                let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                dirs.sort();
                for dir in dirs {
                    if is_symlink(&dir) || !dir.is_dir() {
                        continue;
                    }
                    let toml_path = dir.join("automation.toml");
                    let Ok(bytes) = read_regular_file_bounded(&toml_path, MAX_CONFIG_BYTES) else {
                        continue;
                    };
                    let Ok(text) = String::from_utf8(bytes) else {
                        continue;
                    };
                    let doc = parse_toml_table(&text);
                    let fallback_id = dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    let record = extract_codex_toml_task_record(&doc, &fallback_id);
                    if let Some(task) = normalize_codex_task_record(
                        &record,
                        "toml",
                        &toml_path,
                        &project_roots,
                        &mut warnings,
                    ) {
                        if seen_ids.insert(task.source_id.clone()) {
                            tasks.push(task);
                        }
                    }
                }
            }
        }

        // 3. Scan SQLite automation databases (`sqlite/*.db`).
        let sqlite_dir = self.codex_home.join("sqlite");
        if sqlite_dir.is_dir() && !is_symlink(&sqlite_dir) {
            if let Ok(rd) = fs::read_dir(&sqlite_dir) {
                let mut dbs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                dbs.sort();
                for db_path in dbs {
                    if db_path.extension().and_then(|e| e.to_str()) != Some("db") {
                        continue;
                    }
                    if is_symlink(&db_path) || !db_path.is_file() {
                        continue;
                    }
                    let (rows, thread_ids, mut db_warnings) =
                        read_codex_sqlite_automations(&db_path);
                    warnings.append(&mut db_warnings);
                    run_thread_ids.extend(thread_ids);
                    for row in rows {
                        if let Some(task) = normalize_codex_task_record(
                            &row,
                            "sqlite",
                            &db_path,
                            &project_roots,
                            &mut warnings,
                        ) {
                            if seen_ids.insert(task.source_id.clone()) {
                                tasks.push(task);
                            }
                        }
                    }
                }
            }
        }

        tasks.sort_by(|a, b| a.source_id.cmp(&b.source_id));
        (tasks, warnings, run_thread_ids)
    }

    fn discover_sessions(
        &self,
        limit: usize,
        automation_run_thread_ids: &HashSet<String>,
    ) -> (Vec<SourceSession>, Vec<String>, Vec<String>) {
        let mut warnings = Vec::new();
        let mut index_map: HashMap<String, CodexRolloutRecord> = HashMap::new();
        let mut indexed = 0usize;

        for (dir_name, archived_flag) in [("sessions", false), ("archived_sessions", true)] {
            let root = self.codex_home.join(dir_name);
            for path in collect_files_recursive(&root, Some("jsonl"), MAX_INDEX_FILES) {
                indexed += 1;
                if indexed > MAX_INDEX_FILES {
                    warnings.push(
                        "Codex rollout discovery reached its safety limit; older candidate files were not scanned."
                            .to_string(),
                    );
                    break;
                }
                let Some(mut rec) = read_codex_rollout_metadata(&path) else {
                    continue;
                };
                rec.archived = Some(archived_flag);
                if let Some(existing) = index_map.get_mut(&rec.thread_id) {
                    if !existing.paths.contains(&rec.path) {
                        existing.paths.push(rec.path.clone());
                        existing.paths.sort();
                    }
                    if rec.updated_at > existing.updated_at {
                        existing.updated_at = rec.updated_at.clone();
                    }
                    if existing.created_at.is_empty()
                        || (!rec.created_at.is_empty() && rec.created_at < existing.created_at)
                    {
                        existing.created_at = rec.created_at;
                    }
                    if existing.title.is_empty() {
                        existing.title = rec.title;
                    }
                    if existing.cwd.is_empty() {
                        existing.cwd = rec.cwd;
                    }
                    if existing.non_root_kind.is_empty() {
                        existing.non_root_kind = rec.non_root_kind;
                    }
                    if existing.archived != rec.archived {
                        existing.archived = None;
                    }
                } else {
                    index_map.insert(rec.thread_id.clone(), rec);
                }
            }
        }

        // Apply session_index.jsonl user-assigned titles.
        let session_index_path = self.codex_home.join("session_index.jsonl");
        if !is_symlink(&session_index_path) && session_index_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&session_index_path) {
                for line in raw.lines().take(MAX_INDEX_FILES) {
                    if let Ok(val) = serde_json::from_str::<Value>(line) {
                        let tid = val.get("id").and_then(Value::as_str).unwrap_or("");
                        let tname = val.get("thread_name").and_then(Value::as_str).unwrap_or("");
                        if let Some(rec) = index_map.get_mut(tid) {
                            if !tname.trim().is_empty() {
                                rec.title = tname.trim().chars().take(200).collect();
                            }
                        }
                    }
                }
            }
        }

        let mut ignored_ids: Vec<String> = Vec::new();
        let mut root_records: Vec<CodexRolloutRecord> = Vec::new();
        for rec in index_map.into_values() {
            if !rec.non_root_kind.is_empty() || automation_run_thread_ids.contains(&rec.thread_id) {
                ignored_ids.push(rec.thread_id);
            } else if rec.archived.is_none() {
                warnings.push(format!(
                    "Skipped Codex thread {}: conflicting archive states.",
                    rec.thread_id
                ));
            } else {
                root_records.push(rec);
            }
        }
        ignored_ids.extend(automation_run_thread_ids.iter().cloned());

        root_records.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.path.cmp(&a.path))
        });

        let mut sessions = Vec::new();
        for rec in root_records.into_iter().take(limit) {
            match read_codex_rollout_history(&rec.paths) {
                Ok(history) if has_dialogue(&history) => {
                    let first_user = history
                        .iter()
                        .find(|h| h.kind == SourceHistoryKind::User && !h.text.trim().is_empty())
                        .map(|h| h.text.as_str())
                        .unwrap_or("");
                    let title = if !rec.title.is_empty() {
                        rec.title.clone()
                    } else if !first_user.is_empty() {
                        first_user.split_whitespace().collect::<Vec<_>>().join(" ")
                    } else {
                        let prefix: String = rec.thread_id.chars().take(8).collect();
                        format!("Codex {prefix}")
                    };
                    let mut metadata = BTreeMap::new();
                    metadata.insert("source".to_string(), json!("codex-rollout-jsonl"));
                    metadata.insert("offline_recovery".to_string(), json!(true));
                    sessions.push(SourceSession {
                        source_id: rec.thread_id,
                        title: title.chars().take(200).collect(),
                        cwd: rec.cwd,
                        created_at: parse_datetime_any(Some(&Value::String(rec.created_at))),
                        updated_at: parse_datetime_any(Some(&Value::String(rec.updated_at))),
                        archived: rec.archived.unwrap_or(false),
                        history,
                        metadata,
                    });
                }
                Ok(_) => {
                    warnings.push(format!(
                        "Skipped Codex thread {}: no readable user or assistant messages were recovered.",
                        rec.thread_id
                    ));
                }
                Err(e) => {
                    warnings.push(format!(
                        "Could not read Codex thread {}: {}",
                        rec.thread_id, e
                    ));
                }
            }
        }

        (sessions, ignored_ids, warnings)
    }
}

#[derive(Debug, Clone)]
struct CodexRolloutRecord {
    thread_id: String,
    path: PathBuf,
    paths: Vec<PathBuf>,
    cwd: String,
    title: String,
    created_at: String,
    updated_at: String,
    non_root_kind: String,
    archived: Option<bool>,
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
            .expect("valid uuid regex")
    })
}

fn codex_non_root_kind(payload: &serde_json::Map<String, Value>) -> String {
    if let Some(src) = payload.get("source") {
        match src {
            Value::Object(map) => {
                for (k, v) in map {
                    let kl = k.to_ascii_lowercase();
                    if kl == "internal" {
                        let sub = v.as_str().unwrap_or("unknown").to_ascii_lowercase();
                        return format!("internal:{sub}");
                    }
                    if kl == "subagent" || kl == "sub_agent" {
                        let sub = v.as_str().unwrap_or("unknown").to_ascii_lowercase();
                        return format!("subagent:{sub}");
                    }
                }
            }
            Value::String(s) => {
                let sl = s.to_ascii_lowercase();
                if sl.starts_with("internal")
                    || sl.starts_with("subagent")
                    || sl.starts_with("sub_agent")
                {
                    return sl;
                }
            }
            _ => {}
        }
    }
    let ts = payload
        .get("thread_source")
        .or_else(|| payload.get("threadSource"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        ts.as_str(),
        "subagent" | "sub_agent" | "memory_consolidation" | "automation"
    ) {
        return ts;
    }
    String::new()
}

fn read_codex_rollout_metadata(path: &Path) -> Option<CodexRolloutRecord> {
    let raw = fs::read_to_string(path).ok()?;
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let mut thread_id = uuid_regex()
        .captures(stem)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let mut cwd = String::new();
    let mut title = String::new();
    let mut created_at = String::new();
    let mut updated_at = String::new();
    let mut non_root_kind = String::new();
    let mut meta_seen = false;

    for line in raw.lines().take(MAX_HEADER_LINES) {
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        let Ok(Value::Object(entry)) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(ts) = entry.get("timestamp").and_then(Value::as_str) {
            if !ts.is_empty() {
                if created_at.is_empty() {
                    created_at = ts.to_string();
                }
                updated_at = ts.to_string();
            }
        }
        let entry_type = entry.get("type").and_then(Value::as_str).unwrap_or("");
        let Some(payload) = entry.get("payload").and_then(Value::as_object) else {
            continue;
        };
        match entry_type {
            "session_meta" if !meta_seen => {
                meta_seen = true;
                if let Some(id) = payload
                    .get("id")
                    .or_else(|| payload.get("session_id"))
                    .and_then(Value::as_str)
                {
                    if !id.is_empty() {
                        thread_id = id.to_string();
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(Value::as_str) {
                    if !c.is_empty() {
                        cwd = c.to_string();
                    }
                }
                if let Some(ts) = payload.get("timestamp").and_then(Value::as_str) {
                    if !ts.is_empty() {
                        created_at = ts.to_string();
                    }
                }
                let nr = codex_non_root_kind(payload);
                if !nr.is_empty() {
                    non_root_kind = nr;
                }
            }
            "turn_context" => {
                if let Some(c) = payload.get("cwd").and_then(Value::as_str) {
                    if !c.is_empty() {
                        cwd = c.to_string();
                    }
                }
            }
            "event_msg" if title.is_empty() => {
                for item in codex_history_items(entry_type, payload, "") {
                    if item.kind == SourceHistoryKind::User && !item.text.is_empty() {
                        title = item.text.split_whitespace().collect::<Vec<_>>().join(" ");
                        title = title.chars().take(200).collect();
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    if thread_id.is_empty() {
        return None;
    }
    let canon =
        normalize_resolved_path(fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    Some(CodexRolloutRecord {
        thread_id,
        path: canon.clone(),
        paths: vec![canon],
        cwd,
        title,
        created_at: created_at.clone(),
        updated_at: if updated_at.is_empty() {
            created_at
        } else {
            updated_at
        },
        non_root_kind,
        archived: Some(false),
    })
}

fn read_codex_rollout_history(paths: &[PathBuf]) -> Result<Vec<SourceHistoryItem>> {
    let mut history = Vec::new();
    let mut seen: HashSet<(SourceHistoryKind, String)> = HashSet::new();
    let mut total_bytes = 0usize;

    for path in paths {
        let data = read_regular_file_bounded(path, MAX_SESSION_BYTES)?;
        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > MAX_SESSION_BYTES {
            return Err(QwenPawError::Validation(format!(
                "Codex rollout exceeds safety limit: {}",
                path.display()
            )));
        }
        let text = String::from_utf8_lossy(&data);
        for line in text.lines() {
            if line.len() > MAX_LINE_BYTES {
                continue;
            }
            let Ok(Value::Object(entry)) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let entry_type = entry.get("type").and_then(Value::as_str).unwrap_or("");
            let ts = entry.get("timestamp").and_then(Value::as_str).unwrap_or("");
            let Some(payload) = entry.get("payload").and_then(Value::as_object) else {
                continue;
            };
            for item in codex_history_items(entry_type, payload, ts) {
                if !item.item_id.is_empty() && !seen.insert((item.kind, item.item_id.clone())) {
                    continue;
                }
                history.push(item);
                if history.len() > MAX_HISTORY_ITEMS {
                    return Err(QwenPawError::Validation(
                        "Codex rollout exceeds history item limit".to_string(),
                    ));
                }
            }
        }
    }
    Ok(history)
}

fn codex_history_items(
    entry_type: &str,
    payload: &serde_json::Map<String, Value>,
    timestamp: &str,
) -> Vec<SourceHistoryItem> {
    let eff_payload = if entry_type == "event_msg"
        && payload.get("type").and_then(Value::as_str) == Some("item_completed")
    {
        match payload.get("item").and_then(Value::as_object) {
            Some(obj) => obj,
            None => return Vec::new(),
        }
    } else {
        payload
    };

    let ptype = eff_payload
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let item_id = eff_payload
        .get("call_id")
        .or_else(|| eff_payload.get("id"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let serialized = serde_json::to_string(eff_payload).unwrap_or_default();
            let digest = sha256_hex(format!("{timestamp}\0{entry_type}\0{serialized}").as_bytes());
            format!("rollout-{}", &digest[..24])
        });

    if entry_type == "event_msg" {
        let kind = match ptype {
            "user_message" | "UserMessage" => Some(SourceHistoryKind::User),
            "agent_message" | "AgentMessage" => Some(SourceHistoryKind::Message),
            "agent_reasoning" => Some(SourceHistoryKind::Reasoning),
            _ => None,
        };
        let Some(k) = kind else {
            return Vec::new();
        };
        let text = extract_visible_text(eff_payload);
        if text.is_empty() {
            return Vec::new();
        }
        return vec![SourceHistoryItem {
            kind: k,
            text,
            item_id,
            tool_name: String::new(),
            data: BTreeMap::new(),
        }];
    }

    if entry_type != "response_item" {
        return Vec::new();
    }

    if matches!(
        ptype,
        "custom_tool_call"
            | "function_call"
            | "local_shell_call"
            | "computer_call"
            | "web_search_call"
    ) {
        let tool_name = eff_payload
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                if ptype == "local_shell_call" {
                    "shell".to_string()
                } else {
                    ptype.to_string()
                }
            });
        let arguments = eff_payload
            .get("input")
            .or_else(|| eff_payload.get("arguments"))
            .or_else(|| eff_payload.get("action"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut data = BTreeMap::new();
        data.insert("arguments".to_string(), arguments);
        data.insert("provider_type".to_string(), json!(ptype));
        return vec![SourceHistoryItem {
            kind: SourceHistoryKind::ToolCall,
            text: String::new(),
            item_id,
            tool_name,
            data,
        }];
    }

    if matches!(
        ptype,
        "custom_tool_call_output"
            | "function_call_output"
            | "local_shell_call_output"
            | "computer_call_output"
    ) {
        let mut data = BTreeMap::new();
        data.insert("provider_type".to_string(), json!(ptype));
        return vec![SourceHistoryItem {
            kind: SourceHistoryKind::ToolOutput,
            text: extract_visible_text(eff_payload),
            item_id,
            tool_name: String::new(),
            data,
        }];
    }

    Vec::new()
}

fn extract_visible_text(payload: &serde_json::Map<String, Value>) -> String {
    for key in ["message", "text", "output"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            return s.to_string();
        }
    }
    if let Some(content) = payload.get("content") {
        if let Some(s) = content.as_str() {
            return s.to_string();
        }
        if let Some(arr) = content.as_array() {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(obj) => obj
                        .get("text")
                        .or_else(|| obj.get("output_text"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    _ => None,
                })
                .collect();
            return parts.join("\n");
        }
    }
    if let Some(out) = payload.get("output") {
        if !out.is_null() {
            return serde_json::to_string(out).unwrap_or_default();
        }
    }
    String::new()
}

fn has_dialogue(history: &[SourceHistoryItem]) -> bool {
    history.iter().any(|item| {
        matches!(
            item.kind,
            SourceHistoryKind::User | SourceHistoryKind::Message
        ) && !item.text.trim().is_empty()
    })
}

fn extract_codex_toml_task_record(
    doc: &Value,
    fallback_id: &str,
) -> serde_json::Map<String, Value> {
    let main = doc
        .get("automation")
        .and_then(Value::as_object)
        .or_else(|| doc.as_object());
    let schedule = main
        .and_then(|m| m.get("schedule"))
        .or_else(|| doc.get("schedule"))
        .and_then(Value::as_object);
    let target = main
        .and_then(|m| m.get("target"))
        .or_else(|| doc.get("target"))
        .and_then(Value::as_object);
    let execution = main
        .and_then(|m| m.get("execution"))
        .or_else(|| doc.get("execution"))
        .and_then(Value::as_object);

    let pick = |keys: &[&str], scopes: &[Option<&serde_json::Map<String, Value>>]| -> Value {
        for scope in scopes.iter().flatten() {
            for k in keys {
                if let Some(v) = scope.get(*k) {
                    if !v.is_null() {
                        return v.clone();
                    }
                }
            }
        }
        Value::Null
    };

    let mut out = serde_json::Map::new();
    let id = pick(&["id", "automation_id", "automationId"], &[main]);
    out.insert(
        "id".to_string(),
        if id.is_null() {
            Value::String(fallback_id.to_string())
        } else {
            id
        },
    );
    out.insert("name".to_string(), pick(&["name", "title"], &[main]));
    out.insert(
        "prompt".to_string(),
        pick(&["prompt", "task", "instruction"], &[main]),
    );
    out.insert("status".to_string(), pick(&["status"], &[main]));
    out.insert("enabled".to_string(), pick(&["enabled"], &[main]));
    out.insert(
        "rrule".to_string(),
        pick(&["rrule", "rule"], &[main, schedule, doc.as_object()]),
    );
    out.insert(
        "run_at".to_string(),
        pick(
            &["run_at", "runAt", "scheduled_at", "scheduledAt"],
            &[main, schedule, doc.as_object()],
        ),
    );
    out.insert(
        "timezone".to_string(),
        pick(
            &["timezone", "time_zone", "timeZone", "tzid"],
            &[main, schedule, doc.as_object()],
        ),
    );
    out.insert(
        "schedule_type".to_string(),
        pick(&["type", "schedule_type"], &[schedule]),
    );
    out.insert(
        "cwd".to_string(),
        pick(
            &["cwd", "source_cwd", "working_directory", "workingDirectory"],
            &[main, target, doc.as_object()],
        ),
    );
    out.insert(
        "cwds".to_string(),
        pick(&["cwds"], &[main, target, doc.as_object()]),
    );
    out.insert(
        "kind".to_string(),
        pick(&["kind", "automation_kind", "automationKind"], &[main]),
    );
    out.insert(
        "target_type".to_string(),
        pick(&["target_type", "targetType"], &[main, target]),
    );
    out.insert(
        "project_id".to_string(),
        pick(&["project_id", "projectId"], &[main, target]),
    );
    out.insert(
        "target_thread_id".to_string(),
        pick(&["target_thread_id", "targetThreadId"], &[main, target]),
    );
    out.insert(
        "execution_environment".to_string(),
        pick(
            &["execution_environment", "executionEnvironment"],
            &[main, execution],
        ),
    );
    out
}

fn normalize_codex_task_record(
    record: &serde_json::Map<String, Value>,
    source_format: &str,
    source_path: &Path,
    project_roots: &HashMap<String, Vec<String>>,
    warnings: &mut Vec<String>,
) -> Option<SourceScheduledTask> {
    let automation_id = record
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let fallback_name = format!(
        "Codex automation {}",
        automation_id.chars().take(8).collect::<String>()
    );
    let name = record
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_name)
        .to_string();
    let prompt = record
        .get("prompt")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let raw_rrule = record
        .get("rrule")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let raw_tz = record
        .get("timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let mut cron = String::new();
    let mut rrule_tz = String::new();
    let mut unsupported_reason = String::new();
    if !raw_rrule.is_empty() {
        let (c, tz_hint, reason) = rrule_to_cron(&raw_rrule);
        cron = c;
        rrule_tz = tz_hint;
        unsupported_reason = reason;
    }

    let mut timezone = if !raw_tz.is_empty() {
        raw_tz
    } else if !rrule_tz.is_empty() {
        rrule_tz
    } else {
        "UTC".to_string()
    };
    if !valid_iana_timezone(&timezone) {
        if unsupported_reason.is_empty() {
            unsupported_reason = "source timezone is not a valid IANA timezone".to_string();
        }
        timezone = "UTC".to_string();
    }

    let mut run_at = None;
    let mut schedule_type = "unsupported".to_string();
    let declared_type = record
        .get("schedule_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let raw_run_at = record.get("run_at").filter(|v| !v.is_null());
    if !raw_rrule.is_empty() {
        if !cron.is_empty() && unsupported_reason.is_empty() {
            schedule_type = "cron".to_string();
        }
    } else if raw_run_at.is_some() || declared_type == "once" {
        if let Some(dt) = parse_datetime_any(raw_run_at) {
            run_at = Some(dt);
            if unsupported_reason.is_empty() {
                schedule_type = "once".to_string();
            }
        } else if unsupported_reason.is_empty() {
            unsupported_reason = "one-time schedule has an invalid run_at value".to_string();
        }
    } else if unsupported_reason.is_empty() {
        unsupported_reason = "automation has no RRULE or one-time run_at".to_string();
    }

    if prompt.is_empty() {
        schedule_type = "unsupported".to_string();
        cron.clear();
        run_at = None;
        warnings.push(format!(
            "Codex automation {:?} has no prompt and cannot be promoted.",
            automation_id
        ));
    }

    let enabled = match record.get("enabled") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => record
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("ACTIVE")),
    };

    let mut cwds = Vec::new();
    if let Some(c) = record
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cwds.push(c.to_string());
    }
    if let Some(arr) = record.get("cwds").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            let t = item.trim();
            if !t.is_empty() && !cwds.iter().any(|x| x == t) {
                cwds.push(t.to_string());
            }
        }
    } else if let Some(s) = record.get("cwds").and_then(Value::as_str) {
        if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(s) {
            for item in arr.iter().filter_map(Value::as_str) {
                let t = item.trim();
                if !t.is_empty() && !cwds.iter().any(|x| x == t) {
                    cwds.push(t.to_string());
                }
            }
        }
    }
    let project_id = record
        .get("project_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if cwds.is_empty() {
        if let Some(roots) = project_roots.get(&project_id) {
            cwds.extend(roots.iter().cloned());
        }
    }
    let cwd = cwds.first().cloned().unwrap_or_default();

    let mut metadata = BTreeMap::new();
    metadata.insert("source_format".to_string(), json!(source_format));
    metadata.insert(
        "source_path".to_string(),
        json!(source_path.to_string_lossy().as_ref()),
    );
    metadata.insert("source_automation_id".to_string(), json!(automation_id));
    metadata.insert("source_rrule".to_string(), json!(raw_rrule));
    metadata.insert("source_cwds".to_string(), json!(cwds));
    if let Some(kind) = record.get("kind").and_then(Value::as_str) {
        metadata.insert("source_kind".to_string(), json!(kind));
    }
    if let Some(tid) = record.get("target_thread_id").and_then(Value::as_str) {
        metadata.insert("target_thread_id".to_string(), json!(tid));
    }
    if let Some(env_kind) = record.get("execution_environment").and_then(Value::as_str) {
        metadata.insert("execution_environment".to_string(), json!(env_kind));
    }
    if !unsupported_reason.is_empty() {
        metadata.insert("unsupported_reason".to_string(), json!(unsupported_reason));
    }

    Some(SourceScheduledTask {
        source_id: automation_id,
        name,
        schedule_type,
        cron,
        run_at,
        timezone,
        prompt,
        cwd,
        enabled,
        metadata,
    })
}

fn read_codex_sqlite_automations(
    db_path: &Path,
) -> (
    Vec<serde_json::Map<String, Value>>,
    HashSet<String>,
    Vec<String>,
) {
    let mut rows = Vec::new();
    let mut thread_ids = HashSet::new();
    let mut warnings = Vec::new();

    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match rusqlite::Connection::open_with_flags(db_path, flags) {
        Ok(c) => c,
        Err(e) => {
            warnings.push(format!(
                "Could not read Codex automation database {}: {}",
                db_path.display(),
                e
            ));
            return (rows, thread_ids, warnings);
        }
    };

    let has_automations: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='automations'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);

    if has_automations {
        let mut col_stmt = match conn.prepare("PRAGMA table_info(automations)") {
            Ok(s) => s,
            Err(_) => return (rows, thread_ids, warnings),
        };
        let cols: Vec<String> = col_stmt
            .query_map([], |r| r.get::<_, String>(1))
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        let allowed = [
            "id",
            "name",
            "prompt",
            "status",
            "enabled",
            "cwds",
            "cwd",
            "rrule",
            "run_at",
            "timezone",
            "project_id",
            "kind",
            "execution_environment",
            "target_thread_id",
        ];
        let selected: Vec<String> = cols
            .into_iter()
            .filter(|c| allowed.contains(&c.to_ascii_lowercase().as_str()))
            .collect();
        if !selected.is_empty() && selected.iter().any(|c| c.eq_ignore_ascii_case("id")) {
            let select_clause = selected
                .iter()
                .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("SELECT {select_clause} FROM automations LIMIT 1000");
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(mapped) = stmt.query_map([], |row| {
                    let mut map = serde_json::Map::new();
                    for (idx, col) in selected.iter().enumerate() {
                        let key = col.to_ascii_lowercase();
                        let val = match row.get_ref(idx)? {
                            rusqlite::types::ValueRef::Null => Value::Null,
                            rusqlite::types::ValueRef::Integer(i) => json!(i),
                            rusqlite::types::ValueRef::Real(f) => json!(f),
                            rusqlite::types::ValueRef::Text(t) => {
                                Value::String(String::from_utf8_lossy(t).into_owned())
                            }
                            rusqlite::types::ValueRef::Blob(_) => Value::Null,
                        };
                        map.insert(key, val);
                    }
                    Ok(map)
                }) {
                    for item in mapped.flatten() {
                        rows.push(item);
                    }
                }
            }
        }
    }

    let has_runs: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='automation_runs'",
            [],
            |_| Ok(true),
        )
        .unwrap_or(false);
    if has_runs {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT thread_id FROM automation_runs WHERE thread_id IS NOT NULL LIMIT 10000",
        ) {
            if let Ok(mapped) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                for tid in mapped.flatten() {
                    let trimmed = tid.trim();
                    if !trimmed.is_empty() {
                        thread_ids.insert(trimmed.to_string());
                    }
                }
            }
        }
    }

    (rows, thread_ids, warnings)
}

fn read_codex_cached_plugin(
    cache_root: &Path,
    marketplace: &str,
    name: &str,
) -> (String, String, Option<PathBuf>, Value) {
    let plugin_root = cache_root.join(marketplace).join(name);
    if !plugin_root.is_dir() {
        return (String::new(), String::new(), None, Value::Null);
    }
    let mut manifests = Vec::new();
    if let Ok(rd) = fs::read_dir(&plugin_root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if is_symlink(&p) || !p.is_dir() {
                continue;
            }
            for sub in [".codex-plugin/plugin.json", ".claude-plugin/plugin.json"] {
                let candidate = p.join(sub);
                if candidate.is_file() && !is_symlink(&candidate) {
                    manifests.push(candidate);
                }
            }
        }
    }
    manifests.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    });
    manifests.reverse();
    let Some(manifest_path) = manifests.first() else {
        return (String::new(), String::new(), None, Value::Null);
    };
    let Some(manifest) = read_json_bounded(manifest_path) else {
        return (String::new(), String::new(), None, Value::Null);
    };
    let source = manifest_path
        .parent()
        .and_then(|p| p.parent())
        .filter(|p| !is_symlink(p) && p.is_dir())
        .and_then(|p| fs::canonicalize(p).ok().map(normalize_resolved_path));
    let version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let display_name = manifest
        .get("displayName")
        .or_else(|| manifest.get("interface").and_then(|i| i.get("displayName")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    (version, display_name, source, manifest)
}

fn codex_content_bundle(root: &Path, manifest: &Value) -> bool {
    manifest.get("skills").is_some_and(|v| !v.is_null())
        || manifest.get("mcpServers").is_some_and(|v| !v.is_null())
        || !collect_skill_md_files(&root.join("skills"), 1).is_empty()
        || root.join(".mcp.json").is_file()
        || root.join("mcp.json").is_file()
}

fn resolve_qwen_plugin_source(root: &Path, plugin_name: &str) -> String {
    let candidates = [
        root.join(".codex-plugin").join("marketplace.json"),
        root.join(".qoder-plugin").join("marketplace.json"),
        root.join("marketplace.json"),
    ];
    let Some(manifest_path) = candidates.into_iter().find(|p| p.is_file()) else {
        let direct = root.join(plugin_name);
        if direct.join("plugin.json").is_file() {
            return fs::canonicalize(direct)
                .map(|p| normalize_resolved_path(p).to_string_lossy().into_owned())
                .unwrap_or_default();
        }
        return String::new();
    };
    let Some(manifest) = read_json_bounded(&manifest_path) else {
        return String::new();
    };
    let Some(entries) = manifest.get("plugins").and_then(Value::as_array) else {
        return String::new();
    };
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let entry_name = obj
            .get("name")
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if entry_name != plugin_name {
            continue;
        }
        let raw_source = match obj.get("source") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Object(m)) => m
                .get("path")
                .or_else(|| m.get("url"))
                .or_else(|| m.get("source"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => String::new(),
        };
        let trimmed = raw_source.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return if trimmed.to_ascii_lowercase().ends_with(".zip") {
                trimmed.to_string()
            } else {
                String::new()
            };
        }
        let mut p = PathBuf::from(trimmed);
        if !p.is_absolute() {
            if let Some(parent) = manifest_path.parent() {
                p = parent.join(p);
            }
        }
        if let Ok(canon) = fs::canonicalize(&p).map(normalize_resolved_path) {
            if canon.join("plugin.json").is_file() {
                return canon.to_string_lossy().into_owned();
            }
        }
    }
    String::new()
}

fn is_codex_runtime_bound(command: &str, args: &[String], cwd: &str) -> bool {
    let mut joined = String::from(command);
    for a in args {
        joined.push('\n');
        joined.push_str(a);
    }
    joined.push('\n');
    joined.push_str(cwd);
    [
        "/.codex/",
        "\\.codex\\",
        "ChatGPT.app/Contents/Resources",
        "codex-app-server",
    ]
    .iter()
    .any(|marker| joined.contains(marker))
}

// ---------------------------------------------------------------------------
// QoderProvider
// ---------------------------------------------------------------------------

/// Scanner and locator for Qoder (`~/.qoder` + Qoder `User` data directory).
#[derive(Debug, Clone)]
pub struct QoderProvider {
    pub qoder_home: PathBuf,
    pub user_data_home: PathBuf,
}

impl QoderProvider {
    pub fn new(qoder_home: impl Into<PathBuf>, user_data_home: Option<PathBuf>) -> Self {
        let qoder_home = qoder_home.into();
        let resolved_user_data = user_data_home.unwrap_or_else(|| {
            let env = collect_process_env();
            let home = resolve_user_home_from_env(&env).unwrap_or_else(std::env::temp_dir);
            default_qoder_user_data_with_env(&home, std::env::consts::OS, &env)
        });
        Self {
            qoder_home,
            user_data_home: resolved_user_data,
        }
    }

    pub fn discover_default() -> Result<Self> {
        let loc = resolve_source_location("qoder", None, None)?;
        let fallback_user_data = loc.data_home.join("User");
        Ok(Self {
            qoder_home: loc.data_home,
            user_data_home: loc.user_data_home.unwrap_or(fallback_user_data),
        })
    }

    pub fn scan(&self) -> Result<ProviderInventory> {
        self.scan_with_options(true, MAX_SESSIONS)
    }

    pub fn scan_with_options(
        &self,
        include_sessions: bool,
        limit: usize,
    ) -> Result<ProviderInventory> {
        let mut warnings = Vec::new();
        let memory_projects = self.discover_memory();
        let (marketplaces, plugins) = self.discover_plugins();
        let (mut mcp_servers, mcp_warnings) = self.discover_mcp();
        warnings.extend(mcp_warnings);
        let plugin_mcps = self.discover_plugin_mcps(&plugins, &mut warnings);
        let existing_mcps: HashSet<String> = mcp_servers.iter().map(|m| m.name.clone()).collect();
        for server in plugin_mcps {
            if !existing_mcps.contains(&server.name) {
                mcp_servers.push(server);
            }
        }
        let (scheduled_tasks, task_warnings) = self.discover_scheduled_tasks();
        warnings.extend(task_warnings);

        let (sessions, ignored_session_ids, transcript_count, sess_warnings) = if include_sessions {
            self.discover_sessions(limit)
        } else {
            (Vec::new(), Vec::new(), 0, Vec::new())
        };
        warnings.extend(sess_warnings);

        let skills = self.discover_skills(&sessions);

        let projects_dir = self.qoder_home.join("projects");
        let detected = transcript_count > 0
            || projects_dir.is_dir()
            || !memory_projects.is_empty()
            || !plugins.is_empty()
            || !skills.is_empty()
            || !mcp_servers.is_empty()
            || !marketplaces.is_empty()
            || !scheduled_tasks.is_empty();

        if !detected {
            return Ok(ProviderInventory {
                provider_id: "qoder".to_string(),
                provider_name: "Qoder".to_string(),
                detected: false,
                locator: self.qoder_home.to_string_lossy().into_owned(),
                warnings,
                ..ProviderInventory::default()
            });
        }

        if !scheduled_tasks.is_empty() {
            warnings.push(format!(
                "Prepared {} Qoder scheduled task(s) as disabled QwenPaw Agent jobs.",
                scheduled_tasks.len()
            ));
        }

        Ok(ProviderInventory {
            provider_id: "qoder".to_string(),
            provider_name: "Qoder".to_string(),
            detected: true,
            locator: self.qoder_home.to_string_lossy().into_owned(),
            sessions,
            ignored_session_ids,
            skills,
            mcp_servers,
            memory_projects,
            marketplaces,
            plugins,
            scheduled_tasks,
            warnings,
        })
    }

    fn discover_memory(&self) -> Vec<SourceMemoryProject> {
        let mut projects = Vec::new();
        let memories_root = self.qoder_home.join("memories");
        if memories_root.is_dir() && !is_symlink(&memories_root) {
            if let Ok(rd) = fs::read_dir(&memories_root) {
                let mut accounts: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                accounts.sort();
                for account in accounts {
                    if is_symlink(&account) || !account.is_dir() {
                        continue;
                    }
                    let Some(account_name) = account.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let global_files = collect_markdown_memory_files(&account.join("global"));
                    if !global_files.is_empty() {
                        let mut metadata = BTreeMap::new();
                        metadata.insert("layout".to_string(), json!("qoder_memory_v2"));
                        metadata.insert("scope".to_string(), json!("global"));
                        metadata.insert("account".to_string(), json!(account_name));
                        projects.push(SourceMemoryProject {
                            source_id: format!("qoder-memory:{account_name}:global"),
                            project_key: format!("{account_name}-global"),
                            cwd: String::new(),
                            files: global_files,
                            metadata,
                        });
                    }
                    let scoped_root = account.join("projects");
                    if scoped_root.is_dir() && !is_symlink(&scoped_root) {
                        if let Ok(proj_rd) = fs::read_dir(&scoped_root) {
                            let mut scoped: Vec<PathBuf> =
                                proj_rd.flatten().map(|e| e.path()).collect();
                            scoped.sort();
                            for src in scoped {
                                if is_symlink(&src) || !src.is_dir() {
                                    continue;
                                }
                                let Some(src_name) = src.file_name().and_then(|s| s.to_str())
                                else {
                                    continue;
                                };
                                let files = collect_markdown_memory_files(&src);
                                if files.is_empty() {
                                    continue;
                                }
                                let mut metadata = BTreeMap::new();
                                metadata.insert("layout".to_string(), json!("qoder_memory_v2"));
                                metadata.insert("scope".to_string(), json!("project"));
                                metadata.insert("account".to_string(), json!(account_name));
                                metadata.insert("source_project_key".to_string(), json!(src_name));
                                projects.push(SourceMemoryProject {
                                    source_id: format!(
                                        "qoder-memory:{account_name}:project:{src_name}"
                                    ),
                                    project_key: format!("{account_name}-{src_name}"),
                                    cwd: String::new(),
                                    files,
                                    metadata,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Also scan legacy/project-style `projects/*/memory/**/*.md`.
        let projects_root = self.qoder_home.join("projects");
        if projects_root.is_dir() && !is_symlink(&projects_root) {
            if let Ok(rd) = fs::read_dir(&projects_root) {
                let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                dirs.sort();
                for proj in dirs {
                    if is_symlink(&proj) || !proj.is_dir() {
                        continue;
                    }
                    let Some(proj_name) = proj.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let files = collect_markdown_memory_files(&proj.join("memory"));
                    if files.is_empty() {
                        continue;
                    }
                    let mut metadata = BTreeMap::new();
                    metadata.insert("layout".to_string(), json!("project_memory"));
                    projects.push(SourceMemoryProject {
                        source_id: format!("project-memory:{proj_name}"),
                        project_key: proj_name.to_string(),
                        cwd: String::new(),
                        files,
                        metadata,
                    });
                }
            }
        }

        projects
    }

    fn discover_skills(&self, sessions: &[SourceSession]) -> Vec<SourceSkill> {
        let mut roots: Vec<(PathBuf, &str)> = vec![(self.qoder_home.join("skills"), "user")];
        let mut cwds: BTreeSet<String> = BTreeSet::new();
        for s in sessions {
            if !s.cwd.trim().is_empty() {
                cwds.insert(s.cwd.clone());
            }
        }
        for cwd in cwds {
            roots.push((PathBuf::from(cwd).join(".qoder").join("skills"), "project"));
        }

        let mut skills = Vec::new();
        let mut seen = HashSet::new();
        for (root, scope) in roots {
            if !root.is_dir() || is_symlink(&root) {
                continue;
            }
            let mut candidates = Vec::new();
            if root.join("SKILL.md").is_file() && !is_symlink(&root.join("SKILL.md")) {
                candidates.push(root.clone());
            } else if let Ok(rd) = fs::read_dir(&root) {
                let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                children.sort();
                for child in children {
                    if !is_symlink(&child)
                        && child.is_dir()
                        && child.join("SKILL.md").is_file()
                        && !is_symlink(&child.join("SKILL.md"))
                    {
                        candidates.push(child);
                    }
                }
            }
            for dir in candidates {
                let Ok(canon) = fs::canonicalize(&dir).map(normalize_resolved_path) else {
                    continue;
                };
                if !seen.insert(canon.clone()) {
                    continue;
                }
                let fallback_name = canon
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("skill")
                    .to_string();
                let (name, description) = match fs::read_to_string(canon.join("SKILL.md"))
                    .ok()
                    .and_then(|raw| parse_skill_md(&raw).ok())
                {
                    Some((fm, _)) => (fm.name.unwrap_or(fallback_name), fm.description),
                    None => (fallback_name, String::new()),
                };
                skills.push(SourceSkill {
                    source_id: format!("qoder-skill:{scope}:{}", canon.to_string_lossy()),
                    name,
                    directory: canon,
                    description,
                });
            }
        }
        skills
    }

    fn discover_mcp(&self) -> (Vec<SourceMCPServer>, Vec<String>) {
        let Some(Value::Object(cfg)) = read_json_bounded(&self.qoder_home.join("mcp.json")) else {
            return (Vec::new(), Vec::new());
        };
        let Some(Value::Object(records)) = cfg.get("mcpServers") else {
            return (Vec::new(), Vec::new());
        };
        parse_mcp_servers_map(
            records,
            "qoder:mcp",
            "qoder_mcp_json",
            "Qoder",
            ".qoder/plugins/cache",
        )
    }

    fn discover_plugins(&self) -> (Vec<SourceMarketplace>, Vec<SourcePlugin>) {
        let ledger = read_json_bounded(
            &self
                .qoder_home
                .join("plugins")
                .join("installed_plugins_v2.json"),
        );
        let settings = read_json_bounded(&self.qoder_home.join("settings.json"));
        let enabled_settings = settings
            .as_ref()
            .and_then(|s| s.get("enabledPlugins"))
            .and_then(Value::as_object);
        let Some(records) = ledger
            .as_ref()
            .and_then(|l| l.get("plugins"))
            .and_then(Value::as_object)
        else {
            return (Vec::new(), Vec::new());
        };

        let mut plugins = Vec::new();
        let mut marketplaces_set = BTreeSet::new();
        for (pid, installs_val) in records {
            let Some((name, marketplace)) = pid.rsplit_once('@') else {
                continue;
            };
            let Some(installs) = installs_val.as_array() else {
                continue;
            };
            let valid_records: Vec<&serde_json::Map<String, Value>> =
                installs.iter().filter_map(Value::as_object).collect();
            let setting = enabled_settings.and_then(|m| m.get(pid));
            let enabled_records: Vec<&serde_json::Map<String, Value>> = match setting {
                Some(Value::Bool(false)) => Vec::new(),
                Some(Value::Bool(true)) => valid_records,
                _ => valid_records
                    .into_iter()
                    .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(true))
                    .collect(),
            };
            let Some(first) = enabled_records.first() else {
                continue;
            };
            marketplaces_set.insert(marketplace.to_string());
            let version = first
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let install_path_str = first
                .get("installPath")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mkt_root = self
                .qoder_home
                .join("plugins")
                .join("marketplaces")
                .join(marketplace);
            let install_source = if mkt_root.is_dir() {
                resolve_qwen_plugin_source(&mkt_root, name)
            } else {
                String::new()
            };
            let mut metadata = BTreeMap::new();
            metadata.insert("source_manifest".to_string(), json!("qoder"));
            metadata.insert("install_path".to_string(), json!(install_path_str));
            plugins.push(SourcePlugin {
                source_id: pid.clone(),
                name: name.to_string(),
                marketplace: marketplace.to_string(),
                version,
                install_source,
                metadata,
            });
        }

        let marketplaces = marketplaces_set
            .into_iter()
            .map(|name| {
                let (root, source_type) = if name == "local-custom" {
                    (
                        self.qoder_home.join("plugins").join("custom"),
                        "local_custom",
                    )
                } else {
                    let r = self
                        .qoder_home
                        .join("plugins")
                        .join("marketplaces")
                        .join(&name);
                    let st = if r.is_dir() { "directory" } else { "builtin" };
                    (r, st)
                };
                SourceMarketplace {
                    source_id: format!("qoder:{name}"),
                    name,
                    source: if root.is_dir() {
                        fs::canonicalize(&root)
                            .map(|p| normalize_resolved_path(p).to_string_lossy().into_owned())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    },
                    source_type: source_type.to_string(),
                    ref_name: String::new(),
                }
            })
            .collect();

        (marketplaces, plugins)
    }

    fn discover_plugin_mcps(
        &self,
        plugins: &[SourcePlugin],
        warnings: &mut Vec<String>,
    ) -> Vec<SourceMCPServer> {
        let mut servers = Vec::new();
        let mut seen = HashSet::new();
        for plugin in plugins {
            let source = plugin
                .metadata
                .get("install_path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&plugin.install_source);
            if source.is_empty() || source.starts_with("http://") || source.starts_with("https://")
            {
                continue;
            }
            let root = PathBuf::from(source);
            for fname in [".mcp.json", "mcp.json"] {
                let Some(Value::Object(cfg)) = read_json_bounded(&root.join(fname)) else {
                    continue;
                };
                let Some(Value::Object(rec)) = cfg.get("mcpServers") else {
                    continue;
                };
                let (mut found, mut w) = parse_mcp_servers_map(
                    rec,
                    &format!("qoder:plugin-mcp:{}", plugin.source_id),
                    "qoder_plugin_mcp_json",
                    "Qoder",
                    ".qoder/plugins/cache",
                );
                for s in &mut found {
                    s.metadata
                        .insert("source_plugin".to_string(), json!(plugin.source_id));
                    if seen.insert(s.source_id.clone()) {
                        servers.push(s.clone());
                    }
                }
                warnings.append(&mut w);
            }
        }
        servers
    }

    fn discover_scheduled_tasks(&self) -> (Vec<SourceScheduledTask>, Vec<String>) {
        let store_root = self
            .user_data_home
            .join("globalStorage")
            .join("aicoding.aicoding-agent")
            .join("schedule");
        let v2_path = store_root.join("tasks.v2.json");
        let v1_path = store_root.join("tasks.v1.json");

        // Presence makes v2 authoritative (even if malformed).
        if is_symlink(&v2_path) || v2_path.exists() {
            return load_qoder_schedule_store(&v2_path, 2);
        }
        if is_symlink(&v1_path) || v1_path.exists() {
            return load_qoder_schedule_store(&v1_path, 1);
        }
        (Vec::new(), Vec::new())
    }

    fn discover_sessions(
        &self,
        limit: usize,
    ) -> (Vec<SourceSession>, Vec<String>, usize, Vec<String>) {
        let mut warnings = Vec::new();
        let mut by_id: HashMap<String, QoderTranscriptCandidate> = HashMap::new();
        let projects_root = self.qoder_home.join("projects");
        if projects_root.is_dir() && !is_symlink(&projects_root) {
            if let Ok(rd) = fs::read_dir(&projects_root) {
                let mut proj_dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                proj_dirs.sort();
                for proj in proj_dirs {
                    if is_symlink(&proj) || !proj.is_dir() {
                        continue;
                    }
                    for (dir, is_ide) in [(proj.join("transcript"), true), (proj.clone(), false)] {
                        if !dir.is_dir() || is_symlink(&dir) {
                            continue;
                        }
                        if let Ok(files) = fs::read_dir(&dir) {
                            for entry in files.flatten() {
                                let p = entry.path();
                                if is_symlink(&p) || !p.is_file() {
                                    continue;
                                }
                                if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                                    continue;
                                }
                                let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                                    continue;
                                };
                                let mtime = fs::metadata(&p)
                                    .and_then(|m| m.modified())
                                    .unwrap_or(SystemTime::UNIX_EPOCH);
                                let cand = QoderTranscriptCandidate {
                                    source_id: stem.to_string(),
                                    path: p,
                                    is_ide,
                                    modified_at: mtime,
                                };
                                match by_id.get(&cand.source_id) {
                                    Some(prev)
                                        if (prev.is_ide, prev.modified_at)
                                            >= (cand.is_ide, cand.modified_at) => {}
                                    _ => {
                                        by_id.insert(cand.source_id.clone(), cand);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut candidates: Vec<QoderTranscriptCandidate> = by_id.into_values().collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.modified_at));
        let candidate_count = candidates.len();

        let index = load_qoder_sqlite_index(&self.user_data_home, &mut warnings);
        let mut sessions = Vec::new();
        let mut ignored_ids = Vec::new();
        let mut seen_sessions = HashSet::new();

        for cand in candidates {
            if sessions.len() >= limit {
                break;
            }
            match read_qoder_transcript(&cand, &index, &mut warnings) {
                QoderTranscriptOutcome::Session(sess) => {
                    if seen_sessions.insert(sess.source_id.clone()) {
                        sessions.push(sess);
                    }
                }
                QoderTranscriptOutcome::InternalTrace(id) => {
                    ignored_ids.push(id);
                }
                QoderTranscriptOutcome::Skipped => {}
            }
        }

        (sessions, ignored_ids, candidate_count, warnings)
    }
}

struct QoderTranscriptCandidate {
    source_id: String,
    path: PathBuf,
    is_ide: bool,
    modified_at: SystemTime,
}

#[derive(Default)]
struct QoderIndex {
    history_titles: HashMap<String, (String, String)>,
    modes: HashMap<String, String>,
    quest_titles: HashMap<String, (String, String, String, bool)>,
}

enum QoderTranscriptOutcome {
    Session(SourceSession),
    InternalTrace(String),
    Skipped,
}

fn load_qoder_sqlite_index(user_data: &Path, warnings: &mut Vec<String>) -> QoderIndex {
    let mut index = QoderIndex::default();
    let db = user_data.join("globalStorage").join("state.vscdb");
    if is_symlink(&db) || !db.is_file() {
        return index;
    }
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = match rusqlite::Connection::open_with_flags(&db, flags) {
        Ok(c) => c,
        Err(e) => {
            warnings.push(format!("Could not read Qoder UI history index: {e}"));
            return index;
        }
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT key, value FROM ItemTable WHERE key LIKE 'lingma.chat.localHistory.%' OR key LIKE 'chat.chatMode.session.%' OR key IN ('aicoding.questTaskListSnapshot', 'aicoding.questArchivedTaskList')",
    ) else {
        return index;
    };
    let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    else {
        return index;
    };

    let mut archived_task_ids = HashSet::new();
    let mut raw_quests = Vec::new();
    for (k, v) in rows.flatten() {
        if k.starts_with("lingma.chat.localHistory.") {
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&v) {
                for item in items.iter().filter_map(Value::as_object) {
                    let sid = item
                        .get("sessionId")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if sid.is_empty() {
                        continue;
                    }
                    let title = item
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let cwd = item
                        .get("context")
                        .and_then(|c| c.get("cwd").or_else(|| c.get("projectPath")))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    index.history_titles.insert(sid.to_string(), (title, cwd));
                }
            }
        } else if let Some(sid) = k.strip_prefix("chat.chatMode.session.") {
            if let Ok(Value::String(mode)) = serde_json::from_str::<Value>(&v) {
                index.modes.insert(sid.to_string(), mode);
            }
        } else if k == "aicoding.questArchivedTaskList" {
            if let Ok(Value::Array(ids)) = serde_json::from_str::<Value>(&v) {
                for id in ids.iter().filter_map(Value::as_str) {
                    archived_task_ids.insert(id.to_string());
                }
            }
        } else if k == "aicoding.questTaskListSnapshot" {
            if let Ok(val) = serde_json::from_str::<Value>(&v) {
                raw_quests.push(val);
            }
        }
    }

    for val in raw_quests {
        collect_qoder_quests(&val, &archived_task_ids, &mut index);
    }
    index
}

fn collect_qoder_quests(val: &Value, archived_ids: &HashSet<String>, index: &mut QoderIndex) {
    match val {
        Value::Object(obj) => {
            if let Some(sid) = obj.get("executionSessionId").and_then(Value::as_str) {
                if !sid.is_empty() {
                    let tid = obj
                        .get("id")
                        .or_else(|| obj.get("taskId"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let title = obj
                        .get("name")
                        .or_else(|| obj.get("title"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let cwd = obj
                        .get("cwd")
                        .or_else(|| obj.get("workspacePath"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let archived = archived_ids.contains(&tid);
                    index
                        .quest_titles
                        .insert(sid.to_string(), (tid, title, cwd, archived));
                }
            }
            for child in obj.values() {
                collect_qoder_quests(child, archived_ids, index);
            }
        }
        Value::Array(arr) => {
            for child in arr {
                collect_qoder_quests(child, archived_ids, index);
            }
        }
        _ => {}
    }
}

fn read_qoder_transcript(
    cand: &QoderTranscriptCandidate,
    index: &QoderIndex,
    warnings: &mut Vec<String>,
) -> QoderTranscriptOutcome {
    let Ok(bytes) = read_regular_file_bounded(&cand.path, MAX_SESSION_BYTES) else {
        warnings.push(format!(
            "Skipped Qoder session {}: unreadable or oversized.",
            cand.source_id
        ));
        return QoderTranscriptOutcome::Skipped;
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut history = Vec::new();
    let mut source_id = cand.source_id.clone();
    let mut cwd = String::new();
    let mut first_user_text = String::new();
    let mut timestamps = Vec::new();
    let mut malformed = 0usize;

    for line in text.lines() {
        if line.len() > MAX_LINE_BYTES {
            return QoderTranscriptOutcome::Skipped;
        }
        if line.trim().is_empty() {
            continue;
        }
        let Ok(Value::Object(raw)) = serde_json::from_str::<Value>(line) else {
            malformed += 1;
            continue;
        };
        if let Some(sid) = raw
            .get("sessionId")
            .or_else(|| raw.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            source_id = sid.to_string();
        }
        if cwd.is_empty() {
            for key in ["cwd", "directory", "project_path", "projectPath"] {
                if let Some(c) = raw
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    cwd = c.to_string();
                    break;
                }
            }
        }
        if let Some(ts) = parse_datetime_any(raw.get("timestamp")) {
            timestamps.push(ts);
        }
        let msg_type = raw.get("type").and_then(Value::as_str).unwrap_or("");
        if let Some(msg) = raw.get("message").and_then(Value::as_object) {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or(msg_type);
            let msg_id = raw
                .get("uuid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let blocks: Vec<Value> = match msg.get("content") {
                Some(Value::Array(arr)) => arr.clone(),
                Some(Value::String(s)) => vec![json!({"type": "text", "text": s})],
                _ => Vec::new(),
            };
            for block in blocks {
                let Some(bobj) = block.as_object() else {
                    continue;
                };
                let btype = bobj.get("type").and_then(Value::as_str).unwrap_or("");
                let item_id = bobj
                    .get("id")
                    .or_else(|| bobj.get("tool_use_id"))
                    .and_then(Value::as_str)
                    .unwrap_or(&msg_id)
                    .to_string();
                match btype {
                    "text" => {
                        let t = bobj.get("text").and_then(Value::as_str).unwrap_or("");
                        if first_user_text.is_empty() && role == "user" && !t.trim().is_empty() {
                            first_user_text = t.to_string();
                        }
                        history.push(SourceHistoryItem {
                            kind: if role == "user" {
                                SourceHistoryKind::User
                            } else {
                                SourceHistoryKind::Message
                            },
                            text: t.to_string(),
                            item_id,
                            tool_name: String::new(),
                            data: BTreeMap::new(),
                        });
                    }
                    "thinking" => {
                        history.push(SourceHistoryItem {
                            kind: SourceHistoryKind::Reasoning,
                            text: bobj
                                .get("thinking")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            item_id,
                            tool_name: String::new(),
                            data: BTreeMap::new(),
                        });
                    }
                    "tool_use" => {
                        let mut data = BTreeMap::new();
                        data.insert(
                            "arguments".to_string(),
                            bobj.get("input").cloned().unwrap_or_else(|| json!({})),
                        );
                        history.push(SourceHistoryItem {
                            kind: SourceHistoryKind::ToolCall,
                            text: String::new(),
                            item_id,
                            tool_name: bobj
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("tool")
                                .to_string(),
                            data,
                        });
                    }
                    "tool_result" => {
                        let mut data = BTreeMap::new();
                        data.insert(
                            "is_error".to_string(),
                            json!(bobj
                                .get("is_error")
                                .and_then(Value::as_bool)
                                .unwrap_or(false)),
                        );
                        let content_text = match bobj.get("content") {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Array(arr)) => arr
                                .iter()
                                .filter_map(|i| {
                                    i.get("text")
                                        .or_else(|| i.get("content"))
                                        .and_then(Value::as_str)
                                })
                                .collect::<Vec<_>>()
                                .join("\n"),
                            Some(other) => other.to_string(),
                            None => String::new(),
                        };
                        history.push(SourceHistoryItem {
                            kind: SourceHistoryKind::ToolOutput,
                            text: content_text,
                            item_id,
                            tool_name: String::new(),
                            data,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    if malformed > 0 {
        warnings.push(format!(
            "Qoder session {source_id} ignored {malformed} malformed JSONL line(s)."
        ));
    }
    if history.is_empty() {
        return QoderTranscriptOutcome::Skipped;
    }

    let has_conv = history.iter().any(|h| {
        matches!(
            h.kind,
            SourceHistoryKind::User | SourceHistoryKind::Message | SourceHistoryKind::Reasoning
        ) && !h.text.trim().is_empty()
    });
    if !has_conv {
        return QoderTranscriptOutcome::InternalTrace(cand.source_id.clone());
    }

    let quest = index.quest_titles.get(&source_id);
    let hist_info = index.history_titles.get(&source_id);
    if cwd.is_empty() {
        cwd = quest
            .map(|q| q.2.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| hist_info.map(|h| h.1.clone()))
            .unwrap_or_default();
    }
    let title = quest
        .map(|q| q.1.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| hist_info.map(|h| h.0.clone()).filter(|s| !s.is_empty()))
        .or_else(|| {
            let joined = first_user_text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if joined.is_empty() {
                None
            } else {
                Some(joined)
            }
        })
        .unwrap_or_else(|| {
            let prefix: String = source_id.chars().take(8).collect();
            format!("Qoder {prefix}")
        });

    let mut metadata = BTreeMap::new();
    metadata.insert("source".to_string(), json!("qoder"));
    metadata.insert(
        "layout".to_string(),
        json!(if cand.is_ide { "ide" } else { "sdk" }),
    );
    if let Some(mode) = index.modes.get(&source_id) {
        metadata.insert("mode".to_string(), json!(mode));
    }

    let created_at = timestamps.iter().min().copied();
    let updated_at = timestamps
        .iter()
        .max()
        .copied()
        .or_else(|| Some(DateTime::<Utc>::from(cand.modified_at)));

    QoderTranscriptOutcome::Session(SourceSession {
        source_id,
        title: title.chars().take(200).collect(),
        cwd,
        created_at,
        updated_at,
        archived: quest.is_some_and(|q| q.3),
        history,
        metadata,
    })
}

fn load_qoder_schedule_store(path: &Path, version: u64) -> (Vec<SourceScheduledTask>, Vec<String>) {
    let mut warnings = Vec::new();
    let Ok(bytes) = read_regular_file_bounded(path, 32 * 1024 * 1024) else {
        warnings.push(format!(
            "Could not read Qoder schedule store {}.",
            path.display()
        ));
        return (Vec::new(), warnings);
    };
    let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&bytes) else {
        warnings.push(format!(
            "Qoder schedule store {} has malformed JSON.",
            path.display()
        ));
        return (Vec::new(), warnings);
    };
    if payload.get("version").and_then(Value::as_u64) != Some(version) {
        warnings.push(format!(
            "Qoder schedule store {} has unexpected version.",
            path.display()
        ));
        return (Vec::new(), warnings);
    }
    let Some(Value::Array(raw_tasks)) = payload.get("tasks") else {
        return (Vec::new(), warnings);
    };

    let mut tasks = Vec::new();
    let mut seen_ids = HashSet::new();
    for raw in raw_tasks.iter().filter_map(Value::as_object) {
        let Some(tid) = raw.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if tid.is_empty() || !seen_ids.insert(tid.to_string()) {
            continue;
        }
        if raw.get("deletedAt").is_some_and(|v| !v.is_null())
            || raw.get("cancelledAt").is_some_and(|v| !v.is_null())
        {
            continue;
        }

        let lifecycle = if version == 1 {
            raw.get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase()
        } else {
            raw.get("lifecycle")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| {
                    match raw
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "cancelled" => "cancelled".to_string(),
                        "completed" | "failed" | "running" => "completed".to_string(),
                        "pending" => {
                            if raw.get("enabled").and_then(Value::as_bool) == Some(false) {
                                "paused".to_string()
                            } else {
                                "active".to_string()
                            }
                        }
                        _ => String::new(),
                    }
                })
        };

        let is_terminal = if version == 1 {
            matches!(
                lifecycle.as_str(),
                "cancelled" | "completed" | "failed" | "running"
            )
        } else {
            matches!(lifecycle.as_str(), "cancelled" | "completed" | "failed")
        };
        if is_terminal {
            continue;
        }

        let source_enabled = if version == 2 {
            lifecycle == "active"
        } else {
            raw.get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(lifecycle == "pending")
        };

        let prompt = raw
            .get("prompt")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                raw.get("payload")
                    .and_then(|p| p.get("message"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .trim()
            .to_string();

        let title = raw
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Qoder schedule {tid}"));
        let cwd = raw
            .get("workspacePath")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let tz = if version == 2 {
            raw.get("schedule")
                .and_then(|s| s.get("timezone"))
                .and_then(Value::as_str)
        } else {
            raw.get("timezone").and_then(Value::as_str)
        }
        .unwrap_or("UTC")
        .trim()
        .to_string();

        let (schedule_type, cron, run_at, reason) = map_qoder_schedule(raw, version, &tz, &prompt);
        let mut metadata = BTreeMap::new();
        metadata.insert("provider".to_string(), json!("qoder"));
        metadata.insert("source_store_version".to_string(), json!(version));
        metadata.insert("source_task_id".to_string(), json!(tid));
        metadata.insert("source_lifecycle".to_string(), json!(lifecycle));
        metadata.insert("source_enabled".to_string(), json!(source_enabled));
        if let Some(r) = reason {
            metadata.insert("unsupported_reason".to_string(), json!(r));
        }

        tasks.push(SourceScheduledTask {
            source_id: format!("qoder:schedule:{tid}"),
            name: title,
            schedule_type,
            cron,
            run_at,
            timezone: if valid_iana_timezone(&tz) {
                tz
            } else {
                "UTC".to_string()
            },
            prompt,
            cwd,
            enabled: source_enabled,
            metadata,
        });
    }
    (tasks, warnings)
}

fn map_qoder_schedule(
    raw: &serde_json::Map<String, Value>,
    version: u64,
    tz: &str,
    prompt: &str,
) -> (String, String, Option<DateTime<Utc>>, Option<String>) {
    if prompt.is_empty() {
        return (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("missing prompt".to_string()),
        );
    }
    if !valid_iana_timezone(tz) {
        return (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("invalid timezone".to_string()),
        );
    }
    if version == 1 {
        let Some(run_at) = parse_datetime_any(raw.get("fireAt")) else {
            return (
                "unsupported".to_string(),
                String::new(),
                None,
                Some("invalid fireAt".to_string()),
            );
        };
        return ("once".to_string(), String::new(), Some(run_at), None);
    }
    let Some(sched) = raw.get("schedule").and_then(Value::as_object) else {
        return (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("missing schedule definition".to_string()),
        );
    };
    let Some(start_at) = parse_datetime_any(sched.get("startAt")) else {
        return (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("invalid startAt".to_string()),
        );
    };
    let Some(repeat) = sched.get("repeat").and_then(Value::as_object) else {
        return (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("missing repeat definition".to_string()),
        );
    };
    let freq = repeat
        .get("frequency")
        .and_then(Value::as_str)
        .unwrap_or("");
    match freq {
        "none" => ("once".to_string(), String::new(), Some(start_at), None),
        "every-hour" => {
            let min = repeat.get("minute").and_then(Value::as_u64).unwrap_or(0);
            if min > 59 {
                return (
                    "unsupported".to_string(),
                    String::new(),
                    None,
                    Some("invalid hourly minute".to_string()),
                );
            }
            ("cron".to_string(), format!("{min} * * * *"), None, None)
        }
        "daily" => {
            let Some((h, m)) = parse_wall_clock(repeat.get("time").and_then(Value::as_str)) else {
                return (
                    "unsupported".to_string(),
                    String::new(),
                    None,
                    Some("invalid daily time".to_string()),
                );
            };
            ("cron".to_string(), format!("{m} {h} * * *"), None, None)
        }
        "weekly" => {
            let Some((h, m)) = parse_wall_clock(repeat.get("time").and_then(Value::as_str)) else {
                return (
                    "unsupported".to_string(),
                    String::new(),
                    None,
                    Some("invalid weekly time".to_string()),
                );
            };
            let Some(days) = repeat.get("weekdays").and_then(Value::as_array) else {
                return (
                    "unsupported".to_string(),
                    String::new(),
                    None,
                    Some("invalid weekdays".to_string()),
                );
            };
            let names = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
            let mut mapped = Vec::new();
            for d in days {
                let Some(idx) = d.as_u64() else {
                    return (
                        "unsupported".to_string(),
                        String::new(),
                        None,
                        Some("invalid weekday".to_string()),
                    );
                };
                let Some(name) = names.get(idx as usize) else {
                    return (
                        "unsupported".to_string(),
                        String::new(),
                        None,
                        Some("invalid weekday".to_string()),
                    );
                };
                if !mapped.contains(name) {
                    mapped.push(*name);
                }
            }
            if mapped.is_empty() {
                return (
                    "unsupported".to_string(),
                    String::new(),
                    None,
                    Some("empty weekdays".to_string()),
                );
            }
            (
                "cron".to_string(),
                format!("{m} {h} * * {}", mapped.join(",")),
                None,
                None,
            )
        }
        _ => (
            "unsupported".to_string(),
            String::new(),
            None,
            Some("unsupported repeat frequency".to_string()),
        ),
    }
}

fn parse_wall_clock(raw: Option<&str>) -> Option<(u32, u32)> {
    let (h_str, m_str) = raw?.trim().split_once(':')?;
    let h: u32 = h_str.parse().ok()?;
    let m: u32 = m_str.parse().ok()?;
    if h <= 23 && m <= 59 {
        Some((h, m))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Shared Provider Helpers
// ---------------------------------------------------------------------------

fn read_json_bounded(path: &Path) -> Option<Value> {
    let bytes = read_regular_file_bounded(path, MAX_CONFIG_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn collect_markdown_memory_files(root: &Path) -> Vec<SourceMemoryFile> {
    let mut files = Vec::new();
    let Ok(canon_root) = fs::canonicalize(root).map(normalize_resolved_path) else {
        return files;
    };
    for p in collect_files_recursive(&canon_root, Some("md"), MAX_MEMORY_FILES) {
        if let Ok(rel) = p.strip_prefix(&canon_root) {
            let relative_path = rel.to_path_buf();
            files.push(SourceMemoryFile {
                source_path: p,
                relative_path,
            });
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    files
}

fn extract_string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_string());
        } else if !v.is_null() {
            out.insert(k.clone(), v.to_string());
        }
    }
    out
}

fn parse_mcp_servers_map(
    records: &serde_json::Map<String, Value>,
    source_prefix: &str,
    source_manifest: &str,
    harness: &str,
    runtime_marker: &str,
) -> (Vec<SourceMCPServer>, Vec<String>) {
    let mut servers = Vec::new();
    let mut warnings = Vec::new();
    for (name, raw) in records {
        let Some(obj) = raw.as_object() else {
            warnings.push(format!(
                "{harness} MCP {name:?} has an invalid configuration."
            ));
            continue;
        };
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let url = obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let raw_type = obj
            .get("type")
            .or_else(|| obj.get("transport"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let transport = if !command.is_empty() {
            "stdio".to_string()
        } else if raw_type == "sse" {
            "sse".to_string()
        } else if !url.is_empty() {
            "streamable_http".to_string()
        } else {
            warnings.push(format!(
                "{harness} MCP {name:?} has neither a command nor URL and was skipped."
            ));
            continue;
        };
        let args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut env = extract_string_map(obj.get("env"));
        if let Some(vars) = obj.get("env_vars").and_then(Value::as_array) {
            for v in vars.iter().filter_map(Value::as_str) {
                if !v.is_empty() {
                    env.entry(v.to_string())
                        .or_insert_with(|| format!("${{{v}}}"));
                }
            }
        }
        let mut headers = extract_string_map(obj.get("headers"));
        if let Some(eh) = obj.get("env_http_headers").and_then(Value::as_object) {
            for (hdr, var) in eh {
                if let Some(v) = var.as_str().filter(|s| !s.is_empty()) {
                    headers
                        .entry(hdr.clone())
                        .or_insert_with(|| format!("${{{v}}}"));
                }
            }
        }
        let enabled = obj
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                !obj.get("disabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            });
        let cwd = obj
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let runtime_bound = command.replace('\\', "/").contains(runtime_marker);

        let mut metadata = BTreeMap::new();
        metadata.insert("source_manifest".to_string(), json!(source_manifest));
        metadata.insert("source_runtime_bound".to_string(), json!(runtime_bound));

        servers.push(SourceMCPServer {
            source_id: format!("{source_prefix}:{name}"),
            name: name.clone(),
            transport,
            enabled,
            command,
            args,
            env,
            cwd,
            url,
            headers,
            auth_status: String::new(),
            metadata,
        });
    }
    (servers, warnings)
}

// ---------------------------------------------------------------------------
// TransactionJournal & Crash Recovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalPayload {
    plan_id: String,
    state: String,
    #[serde(default)]
    started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    staged_paths: Vec<PathBuf>,
}

/// Durable in-flight transaction journal for atomic import staging/commit/rollback.
#[derive(Debug, Clone)]
pub struct TransactionJournal {
    pub workspace_dir: PathBuf,
    pub plan_id: String,
    pub path: PathBuf,
    staged_paths: Arc<Mutex<Vec<PathBuf>>>,
}

impl TransactionJournal {
    pub fn new(workspace_dir: impl Into<PathBuf>, plan_id: impl Into<String>) -> Result<Self> {
        let workspace_dir = workspace_dir.into();
        let plan_id = plan_id.into();
        if !is_valid_plan_id(&plan_id) {
            return Err(QwenPawError::Validation(format!(
                "invalid import plan id: {plan_id:?}"
            )));
        }
        let path = Self::journal_path(&workspace_dir, &plan_id);
        Ok(Self {
            workspace_dir,
            plan_id,
            path,
            staged_paths: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn journal_path(workspace_dir: &Path, plan_id: &str) -> PathBuf {
        workspace_dir
            .join(".qwenpaw")
            .join("imports")
            .join("transactions")
            .join(format!("{plan_id}.json"))
    }

    pub fn plan_path(workspace_dir: &Path, plan_id: &str) -> PathBuf {
        workspace_dir
            .join(".qwenpaw")
            .join("imports")
            .join("plans")
            .join(format!("{plan_id}.json"))
    }

    /// Record the start of an import transaction atomically.
    pub async fn begin(&self) -> Result<()> {
        let staged = self.staged_paths.lock().await.clone();
        let payload = JournalPayload {
            plan_id: self.plan_id.clone(),
            state: "applying".to_string(),
            started_at: Some(Utc::now()),
            staged_paths: staged,
        };
        write_json_atomic(&self.path, &payload, Some(0o600))
    }

    /// Register a temporary staging directory/file to be cleaned up on rollback or crash recovery.
    pub async fn register_staged_path(&self, staged_path: PathBuf) -> Result<()> {
        let mut guard = self.staged_paths.lock().await;
        if !guard.contains(&staged_path) {
            guard.push(staged_path);
        }
        let payload = JournalPayload {
            plan_id: self.plan_id.clone(),
            state: "applying".to_string(),
            started_at: Some(Utc::now()),
            staged_paths: guard.clone(),
        };
        write_json_atomic(&self.path, &payload, Some(0o600))
    }

    /// Commit transaction by clearing staged paths and removing the journal marker.
    pub async fn commit(&self) -> Result<()> {
        self.staged_paths.lock().await.clear();
        self.discard().await
    }

    /// Roll back incomplete staged paths, reset plan state to `ready`, and discard journal.
    pub async fn rollback(&self) -> Result<()> {
        let staged: Vec<PathBuf> = self.staged_paths.lock().await.drain(..).collect();
        for path in staged {
            cleanup_staged_path(&self.workspace_dir, &path);
        }
        let plan_path = Self::plan_path(&self.workspace_dir, &self.plan_id);
        if plan_path.is_file() && !is_symlink(&plan_path) {
            if let Ok(raw) = fs::read_to_string(&plan_path) {
                if let Ok(mut plan) = serde_json::from_str::<MigrationPlan>(&raw) {
                    if plan.state == MigrationPlanState::Applying {
                        plan.state = MigrationPlanState::Ready;
                        let _ = write_json_atomic(&plan_path, &plan, Some(0o600));
                    }
                }
            }
        }
        self.discard().await
    }

    /// Remove the journal file if present.
    pub async fn discard(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(QwenPawError::Io(e)),
        }
    }
}

fn cleanup_staged_path(workspace_dir: &Path, path: &Path) {
    let Ok(canon_ws) = fs::canonicalize(workspace_dir) else {
        return;
    };
    let target = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canon_ws.join(path)
    };
    if let Ok(canon_target) = fs::canonicalize(&target) {
        if canon_target.starts_with(&canon_ws) && canon_target != canon_ws {
            if canon_target.is_dir() {
                let _ = fs::remove_dir_all(&canon_target);
            } else if canon_target.is_file() {
                let _ = fs::remove_file(&canon_target);
            }
        }
    }
}

fn quarantine_corrupt_journal(path: &Path) {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("journal.json");
    let target = path.with_file_name(format!("{fname}.corrupt-{ts}-{suffix}"));
    let _ = fs::rename(path, target);
}

/// Recover interrupted import transactions across one or more agent workspace directories.
///
/// Resets interrupted `applying` plans back to `ready`, cleans up any recorded incomplete
/// staging artifacts inside the workspace, quarantines corrupt journals, and returns the
/// recovered `plan_id`s.
pub async fn recover_import_transactions(agent_dirs: &[PathBuf]) -> Result<Vec<String>> {
    let mut recovered = Vec::new();
    for workspace in agent_dirs {
        let tx_root = workspace
            .join(".qwenpaw")
            .join("imports")
            .join("transactions");
        if !tx_root.is_dir() || is_symlink(&tx_root) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&tx_root) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        files.sort();

        for path in files {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_JOURNAL_BYTES {
                quarantine_corrupt_journal(&path);
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                quarantine_corrupt_journal(&path);
                continue;
            };
            if !is_valid_plan_id(stem) {
                quarantine_corrupt_journal(&path);
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(journal) = serde_json::from_str::<JournalPayload>(&raw) else {
                quarantine_corrupt_journal(&path);
                continue;
            };
            if journal.plan_id != stem || journal.state != "applying" {
                quarantine_corrupt_journal(&path);
                continue;
            }
            let plan_path = TransactionJournal::plan_path(workspace, stem);
            let Ok(plan_raw) = fs::read_to_string(&plan_path) else {
                quarantine_corrupt_journal(&path);
                continue;
            };
            let Ok(mut plan) = serde_json::from_str::<MigrationPlan>(&plan_raw) else {
                quarantine_corrupt_journal(&path);
                continue;
            };
            if plan.plan_id != stem {
                quarantine_corrupt_journal(&path);
                continue;
            }

            for staged in &journal.staged_paths {
                cleanup_staged_path(workspace, staged);
            }

            if plan.state == MigrationPlanState::Applying {
                plan.state = MigrationPlanState::Ready;
                write_json_atomic(&plan_path, &plan, Some(0o600))?;
                recovered.push(stem.to_string());
            }
            let _ = fs::remove_file(&path);
        }
    }
    Ok(recovered)
}

// ---------------------------------------------------------------------------
// Fingerprinting, Selection & Compatibility Checking
// ---------------------------------------------------------------------------

fn hash_skill_tree(hasher: &mut Sha256, root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Err(QwenPawError::Validation(format!(
            "Unsafe portable source {}: symbolic links are not allowed",
            root.display()
        )));
    }
    if !meta.is_dir() {
        return Err(QwenPawError::Validation(format!(
            "Unsafe portable source {}: skill root is not a directory",
            root.display()
        )));
    }
    let canon_root = normalize_resolved_path(fs::canonicalize(root)?);
    let mut entries_count = 0usize;
    let mut files_count = 0usize;
    let mut total_bytes = 0usize;
    let mut stack = vec![canon_root.clone()];

    while let Some(dir) = stack.pop() {
        entries_count += 1;
        if entries_count > MAX_SKILL_ENTRIES {
            return Err(QwenPawError::Validation(
                "Skill tree exceeds entry safety limit".to_string(),
            ));
        }
        hasher.update(b"dir:");
        hasher.update(dir.to_string_lossy().as_bytes());

        let mut children: Vec<PathBuf> = fs::read_dir(&dir)?.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children.into_iter().rev() {
            let cmeta = fs::symlink_metadata(&child)?;
            if cmeta.file_type().is_symlink() {
                return Err(QwenPawError::Validation(format!(
                    "Skill contains a symbolic link: {}",
                    child.display()
                )));
            }
            let canon_child = normalize_resolved_path(fs::canonicalize(&child)?);
            if !canon_child.starts_with(&canon_root) {
                return Err(QwenPawError::Validation(format!(
                    "Skill entry escapes root: {}",
                    child.display()
                )));
            }
            if cmeta.is_dir() {
                stack.push(canon_child);
            } else if cmeta.is_file() {
                files_count += 1;
                if files_count > MAX_SKILL_FILES {
                    return Err(QwenPawError::Validation(
                        "Skill tree exceeds file count limit".to_string(),
                    ));
                }
                let data = read_regular_file_bounded(&canon_child, MAX_SKILL_BYTES - total_bytes)?;
                total_bytes += data.len();
                hasher.update(b"file:");
                hasher.update(canon_child.to_string_lossy().as_bytes());
                hasher.update((data.len() as u64).to_be_bytes());
                hasher.update(&data);
            }
        }
    }
    Ok(())
}

fn compute_asset_fingerprints(
    inventory: &ProviderInventory,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut fingerprints = BTreeMap::new();
    let mut errors = BTreeMap::new();

    for project in &inventory.memory_projects {
        let key = format!("memory:{}", project.source_id);
        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_vec(project).unwrap_or_default());
        let mut err_msg = None;
        for f in &project.files {
            if f.relative_path.is_absolute()
                || f.relative_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                err_msg = Some("memory relative path escapes its declared scope".to_string());
                break;
            }
            match read_regular_file_bounded(&f.source_path, MAX_MEMORY_BYTES) {
                Ok(data) => {
                    hasher.update(f.relative_path.to_string_lossy().as_bytes());
                    hasher.update((data.len() as u64).to_be_bytes());
                    hasher.update(&data);
                }
                Err(e) => {
                    err_msg = Some(redact_sensitive_text(&e.to_string(), 500));
                    break;
                }
            }
        }
        if let Some(msg) = err_msg {
            errors.insert(key, msg);
        } else {
            fingerprints.insert(key, hex::encode(hasher.finalize()));
        }
    }

    for skill in &inventory.skills {
        let key = format!("skills:{}", skill.source_id);
        let mut hasher = Sha256::new();
        hasher.update(serde_json::to_vec(skill).unwrap_or_default());
        if let Err(e) = hash_skill_tree(&mut hasher, &skill.directory) {
            errors.insert(key, redact_sensitive_text(&e.to_string(), 500));
        } else {
            fingerprints.insert(key, hex::encode(hasher.finalize()));
        }
    }

    for server in &inventory.mcp_servers {
        let key = format!("mcp:{}", server.source_id);
        let bytes = serde_json::to_vec(server).unwrap_or_default();
        fingerprints.insert(key, sha256_hex(&bytes));
    }

    for plugin in &inventory.plugins {
        let key = format!("plugins:{}", plugin.source_id);
        let bytes = serde_json::to_vec(plugin).unwrap_or_default();
        fingerprints.insert(key, sha256_hex(&bytes));
    }

    for task in &inventory.scheduled_tasks {
        let key = format!("cron:{}", task.source_id);
        let bytes = serde_json::to_vec(task).unwrap_or_default();
        fingerprints.insert(key, sha256_hex(&bytes));
    }

    (fingerprints, errors)
}

fn bound_mcp_plugin(server: &SourceMCPServer) -> Option<&str> {
    let parent = server
        .metadata
        .get("source_plugin")
        .and_then(Value::as_str)?;
    let has_rel = server
        .metadata
        .get("source_plugin_relative_cwd")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !parent.is_empty() && has_rel {
        Some(parent)
    } else {
        None
    }
}

pub fn select_inventory(
    inventory: &ProviderInventory,
    selection: &ImportSelection,
) -> Result<ProviderInventory> {
    selection.validate()?;
    let mut mcp_chosen: HashSet<String> = selection.mcp.iter().cloned().collect();
    let plugin_chosen: HashSet<String> = selection.plugins.iter().cloned().collect();

    for server in &inventory.mcp_servers {
        if let Some(parent) = bound_mcp_plugin(server) {
            if mcp_chosen.contains(&server.source_id) && !plugin_chosen.contains(parent) {
                return Err(QwenPawError::Validation(format!(
                    "plugin-owned MCP {} requires {}",
                    server.source_id, parent
                )));
            }
            if plugin_chosen.contains(parent) {
                mcp_chosen.insert(server.source_id.clone());
            }
        }
    }

    let pick = |avail: Vec<&str>, chosen: &[String], label: &str| -> Result<HashSet<String>> {
        let avail_set: HashSet<&str> = avail.into_iter().collect();
        for id in chosen {
            if !avail_set.contains(id.as_str()) {
                return Err(QwenPawError::Validation(format!(
                    "unknown {label} selection: {id}"
                )));
            }
        }
        Ok(chosen.iter().cloned().collect())
    };

    let mem_set = pick(
        inventory
            .memory_projects
            .iter()
            .map(|p| p.source_id.as_str())
            .collect(),
        &selection.memory,
        "memory",
    )?;
    let cron_set = pick(
        inventory
            .scheduled_tasks
            .iter()
            .map(|t| t.source_id.as_str())
            .collect(),
        &selection.cron,
        "cron",
    )?;
    let skill_set = pick(
        inventory
            .skills
            .iter()
            .map(|s| s.source_id.as_str())
            .collect(),
        &selection.skills,
        "skills",
    )?;
    let _ = pick(
        inventory
            .mcp_servers
            .iter()
            .map(|m| m.source_id.as_str())
            .collect(),
        &selection.mcp,
        "mcp",
    )?;
    let _ = pick(
        inventory
            .plugins
            .iter()
            .map(|p| p.source_id.as_str())
            .collect(),
        &selection.plugins,
        "plugins",
    )?;

    let selected_plugins: Vec<SourcePlugin> = inventory
        .plugins
        .iter()
        .filter(|p| plugin_chosen.contains(&p.source_id))
        .cloned()
        .collect();
    let mkt_refs: HashSet<&str> = selected_plugins
        .iter()
        .map(|p| p.marketplace.as_str())
        .collect();

    Ok(ProviderInventory {
        provider_id: inventory.provider_id.clone(),
        provider_name: inventory.provider_name.clone(),
        detected: inventory.detected,
        locator: inventory.locator.clone(),
        sessions: if selection.sessions {
            inventory.sessions.clone()
        } else {
            Vec::new()
        },
        ignored_session_ids: if selection.sessions {
            inventory.ignored_session_ids.clone()
        } else {
            Vec::new()
        },
        skills: inventory
            .skills
            .iter()
            .filter(|s| skill_set.contains(&s.source_id))
            .cloned()
            .collect(),
        mcp_servers: inventory
            .mcp_servers
            .iter()
            .filter(|m| mcp_chosen.contains(&m.source_id))
            .cloned()
            .collect(),
        memory_projects: inventory
            .memory_projects
            .iter()
            .filter(|p| mem_set.contains(&p.source_id))
            .cloned()
            .collect(),
        marketplaces: inventory
            .marketplaces
            .iter()
            .filter(|m| {
                mkt_refs.contains(m.source_id.as_str()) || mkt_refs.contains(m.name.as_str())
            })
            .cloned()
            .collect(),
        plugins: selected_plugins,
        scheduled_tasks: inventory
            .scheduled_tasks
            .iter()
            .filter(|t| cron_set.contains(&t.source_id))
            .cloned()
            .collect(),
        warnings: inventory.warnings.clone(),
    })
}

pub fn evaluate_compatibility(
    inventory: &ProviderInventory,
    migration_id: &str,
) -> CompatibilityReport {
    let mut assets = Vec::new();
    let mut migrate_count = 0usize;
    let mut repair_count = 0usize;
    let mut failed_safe_count = 0usize;

    for skill in &inventory.skills {
        let skill_md = skill.directory.join("SKILL.md");
        let (zone, reason) = if is_symlink(&skill.directory) || is_symlink(&skill_md) {
            failed_safe_count += 1;
            (
                CompatibilityZone::FailedSafe,
                "Skill contains symbolic link".to_string(),
            )
        } else if !skill_md.is_file() {
            repair_count += 1;
            (
                CompatibilityZone::Repair,
                "Missing SKILL.md manifest".to_string(),
            )
        } else {
            migrate_count += 1;
            (
                CompatibilityZone::Migrate,
                "Valid SKILL.md ready for disabled staging".to_string(),
            )
        };
        assets.push(CompatibilityAssetReport {
            asset_key: format!("skills:{}", skill.source_id),
            asset_type: "skill".to_string(),
            source_id: skill.source_id.clone(),
            name: skill.name.clone(),
            zone,
            reason,
            warnings: Vec::new(),
        });
    }

    for server in &inventory.mcp_servers {
        let risks =
            mcp_inline_secret_risks(&server.command, &server.args, &server.url, &server.cwd);
        let unsupported_transport = !matches!(
            server.transport.as_str(),
            "stdio" | "streamable_http" | "sse"
        );
        let (zone, reason) = if !risks.is_empty() {
            failed_safe_count += 1;
            (
                CompatibilityZone::FailedSafe,
                format!("Inline secret risk detected in {}", risks.join(", ")),
            )
        } else if unsupported_transport {
            failed_safe_count += 1;
            (
                CompatibilityZone::FailedSafe,
                format!("Unsupported MCP transport {:?}", server.transport),
            )
        } else {
            migrate_count += 1;
            (
                CompatibilityZone::Migrate,
                "MCP configuration ready for disabled import".to_string(),
            )
        };
        assets.push(CompatibilityAssetReport {
            asset_key: format!("mcp:{}", server.source_id),
            asset_type: "mcp".to_string(),
            source_id: server.source_id.clone(),
            name: server.name.clone(),
            zone,
            reason,
            warnings: Vec::new(),
        });
    }

    for task in &inventory.scheduled_tasks {
        let (zone, reason) = if task.prompt.trim().is_empty() {
            failed_safe_count += 1;
            (
                CompatibilityZone::FailedSafe,
                "Scheduled task has no prompt".to_string(),
            )
        } else if task.schedule_type == "unsupported" {
            repair_count += 1;
            (
                CompatibilityZone::Repair,
                task.metadata
                    .get("unsupported_reason")
                    .and_then(Value::as_str)
                    .unwrap_or("Unsupported schedule rule")
                    .to_string(),
            )
        } else {
            migrate_count += 1;
            (
                CompatibilityZone::Migrate,
                "Scheduled task ready for disabled import".to_string(),
            )
        };
        assets.push(CompatibilityAssetReport {
            asset_key: format!("scheduled_tasks:{}", task.source_id),
            asset_type: "cron".to_string(),
            source_id: task.source_id.clone(),
            name: task.name.clone(),
            zone,
            reason,
            warnings: Vec::new(),
        });
    }

    for plugin in &inventory.plugins {
        let (zone, reason) = if plugin.install_source.is_empty() {
            repair_count += 1;
            (
                CompatibilityZone::Repair,
                "External plugin lacks independent native QwenPaw source".to_string(),
            )
        } else {
            migrate_count += 1;
            (
                CompatibilityZone::Migrate,
                "Native plugin source available".to_string(),
            )
        };
        assets.push(CompatibilityAssetReport {
            asset_key: format!("plugins:{}", plugin.source_id),
            asset_type: "plugin".to_string(),
            source_id: plugin.source_id.clone(),
            name: plugin.name.clone(),
            zone,
            reason,
            warnings: Vec::new(),
        });
    }

    let mut md = format!(
        "# Portability Compatibility Summary\n\nSource: {}\nMigrate: {}\nRepair: {}\nFailed-Safe: {}\n",
        inventory.provider_id, migrate_count, repair_count, failed_safe_count
    );
    for asset in &assets {
        md.push_str(&format!(
            "- [{}] {}/{}: {}\n",
            match asset.zone {
                CompatibilityZone::Migrate => "migrate",
                CompatibilityZone::Repair => "repair",
                CompatibilityZone::FailedSafe => "failed_safe",
            },
            asset.asset_type,
            asset.name,
            asset.reason
        ));
    }

    CompatibilityReport {
        migration_id: migration_id.to_string(),
        source: inventory.provider_id.clone(),
        assets,
        summary_markdown: md,
        migrate_count,
        repair_count,
        failed_safe_count,
    }
}

// ---------------------------------------------------------------------------
// ProviderImportService & ImportTarget
// ---------------------------------------------------------------------------

/// Destination workspace stores for [`ProviderImportService`].
#[derive(Debug, Clone)]
pub struct ImportTarget {
    pub agent_id: String,
    pub workspace_dir: PathBuf,
    pub skill_manager: Arc<SkillManager>,
    pub mcp_manager: Arc<McpManager>,
    pub jobs_repo: Arc<JsonJobsRepository>,
    pub chat_repo: Arc<JsonChatRepository>,
    pub transcript_store: Arc<TranscriptStore>,
    pub memory_daily_dir: String,
}

impl ImportTarget {
    pub fn from_workspace_dir(
        agent_id: impl Into<String>,
        workspace_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let agent_id = agent_id.into();
        let workspace_dir = workspace_dir.into();
        fs::create_dir_all(&workspace_dir)?;
        let pool_dir = workspace_dir.join("skill_pool");
        let skill_manager = Arc::new(SkillManager::new(workspace_dir.clone(), pool_dir));
        let mcp_manager = Arc::new(McpManager::new(Some(workspace_dir.join("mcp.json"))));
        let jobs_repo = Arc::new(JsonJobsRepository::new(workspace_dir.join("jobs.json")));
        let chat_repo = Arc::new(JsonChatRepository::new(workspace_dir.join("chats.json")));
        let transcript_store =
            Arc::new(TranscriptStore::open(workspace_dir.join("transcripts.db"))?);
        Ok(Self {
            agent_id,
            workspace_dir,
            skill_manager,
            mcp_manager,
            jobs_repo,
            chat_repo,
            transcript_store,
            memory_daily_dir: "memory".to_string(),
        })
    }

    pub fn with_memory_daily_dir(mut self, daily_dir: impl Into<String>) -> Self {
        self.memory_daily_dir = daily_dir.into();
        self
    }
}

/// Selective additive workspace import service coordinating scanners, planners,
/// compatibility checks, transaction journals, and QwenPaw target stores.
#[derive(Debug, Default, Clone)]
pub struct ProviderImportService {
    source_overrides: BTreeMap<String, SourceLocation>,
    user_home_override: Option<PathBuf>,
}

impl ProviderImportService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_source_override(
        mut self,
        source: impl Into<String>,
        location: SourceLocation,
    ) -> Self {
        if let Ok(canon) = canonical_provider_id(&source.into()) {
            self.source_overrides.insert(canon.to_string(), location);
        }
        self
    }

    pub fn with_source_root(
        self,
        source: impl AsRef<str>,
        data_home: impl Into<PathBuf>,
        user_data_home: Option<PathBuf>,
    ) -> Result<Self> {
        let provider_id = canonical_provider_id(source.as_ref())?;
        let data_home = data_home.into();
        let data_home_exists = data_home.is_dir();
        let user_data_home_exists = user_data_home.as_ref().is_some_and(|p| p.is_dir());
        Ok(self.with_source_override(
            provider_id,
            SourceLocation {
                provider_id: provider_id.to_string(),
                data_home,
                data_home_source: "explicit".to_string(),
                user_data_home,
                runtime_path: String::new(),
                data_home_exists,
                user_data_home_exists,
            },
        ))
    }

    pub fn with_user_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.user_home_override = Some(home.into());
        self
    }

    pub fn resolve_location(&self, source: &str) -> Result<SourceLocation> {
        let provider_id = canonical_provider_id(source)?;
        if let Some(loc) = self.source_overrides.get(provider_id) {
            return Ok(loc.clone());
        }
        resolve_source_location(provider_id, None, self.user_home_override.as_deref())
    }

    pub async fn scan(&self, source: &str) -> Result<ProviderInventory> {
        let loc = self.resolve_location(source)?;
        self.scan_location(&loc).await
    }

    pub async fn scan_location(&self, loc: &SourceLocation) -> Result<ProviderInventory> {
        let loc = loc.clone();
        let user_home = self.user_home_override.clone();
        tokio::task::spawn_blocking(move || match loc.provider_id.as_str() {
            "codex" => {
                let mut scanner = CodexProvider::new(loc.data_home);
                if let Some(h) = user_home {
                    scanner = scanner.with_home_dir(h);
                }
                scanner.scan()
            }
            "qoder" => {
                let scanner = QoderProvider::new(loc.data_home, loc.user_data_home);
                scanner.scan()
            }
            other => Err(QwenPawError::Validation(format!(
                "Unsupported provider: {other}"
            ))),
        })
        .await
        .map_err(|e| QwenPawError::Storage(format!("scan task join failed: {e}")))?
    }

    pub async fn create_plan(
        &self,
        target: &ImportTarget,
        source: &str,
    ) -> Result<(MigrationPlan, ProviderInventory)> {
        let inventory = self.scan(source).await?;
        if !inventory.detected {
            let detail = if inventory.warnings.is_empty() {
                "source not found".to_string()
            } else {
                inventory.warnings.join("; ")
            };
            return Err(QwenPawError::NotFound(format!(
                "No migratable data detected for {}: {}",
                inventory.provider_name, detail
            )));
        }
        let plan = self
            .plan_from_inventory(&target.agent_id, &target.workspace_dir, &inventory)
            .await?;
        Ok((plan, inventory))
    }

    pub async fn plan_from_inventory(
        &self,
        agent_id: &str,
        workspace_dir: &Path,
        inventory: &ProviderInventory,
    ) -> Result<MigrationPlan> {
        let (fingerprints, errors) = compute_asset_fingerprints(inventory);
        let mut actions = Vec::new();

        for sess in &inventory.sessions {
            actions.push(MigrationAssetPlan {
                asset_type: "session".to_string(),
                source_id: sess.source_id.clone(),
                name: sess.title.clone(),
                requires_sessions: false,
                blocked_reason: String::new(),
            });
        }
        for proj in &inventory.memory_projects {
            actions.push(MigrationAssetPlan {
                asset_type: "memory".to_string(),
                source_id: proj.source_id.clone(),
                name: proj.project_key.clone(),
                requires_sessions: false,
                blocked_reason: errors
                    .get(&format!("memory:{}", proj.source_id))
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        for skill in &inventory.skills {
            actions.push(MigrationAssetPlan {
                asset_type: "skill".to_string(),
                source_id: skill.source_id.clone(),
                name: skill.name.clone(),
                requires_sessions: false,
                blocked_reason: errors
                    .get(&format!("skills:{}", skill.source_id))
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        for server in &inventory.mcp_servers {
            if bound_mcp_plugin(server).is_some() {
                continue;
            }
            let risks =
                mcp_inline_secret_risks(&server.command, &server.args, &server.url, &server.cwd);
            let blocked_reason = if !risks.is_empty() {
                format!("Inline secret risk in {}", risks.join(", "))
            } else {
                errors
                    .get(&format!("mcp:{}", server.source_id))
                    .cloned()
                    .unwrap_or_default()
            };
            actions.push(MigrationAssetPlan {
                asset_type: "mcp".to_string(),
                source_id: server.source_id.clone(),
                name: server.name.clone(),
                requires_sessions: false,
                blocked_reason,
            });
        }
        for plugin in &inventory.plugins {
            actions.push(MigrationAssetPlan {
                asset_type: "plugin".to_string(),
                source_id: plugin.source_id.clone(),
                name: plugin.name.clone(),
                requires_sessions: false,
                blocked_reason: errors
                    .get(&format!("plugins:{}", plugin.source_id))
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        for task in &inventory.scheduled_tasks {
            let requires_sessions = task
                .metadata
                .get("source_kind")
                .and_then(Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("heartbeat"));
            actions.push(MigrationAssetPlan {
                asset_type: "scheduled_task".to_string(),
                source_id: task.source_id.clone(),
                name: task.name.clone(),
                requires_sessions,
                blocked_reason: errors
                    .get(&format!("cron:{}", task.source_id))
                    .cloned()
                    .unwrap_or_default(),
            });
        }

        let plan = MigrationPlan {
            plan_id: format!("plan-{}", Uuid::new_v4().simple()),
            schema_version: "1".to_string(),
            source: inventory.provider_id.clone(),
            agent_id: agent_id.to_string(),
            created_at: Utc::now(),
            asset_fingerprints: fingerprints,
            actions,
            state: MigrationPlanState::Ready,
        };
        let path = TransactionJournal::plan_path(workspace_dir, &plan.plan_id);
        write_json_atomic(&path, &plan, Some(0o600))?;
        Ok(plan)
    }

    pub fn read_plan(&self, workspace_dir: &Path, plan_id: &str) -> Result<MigrationPlan> {
        if !is_valid_plan_id(plan_id) {
            return Err(QwenPawError::Validation(format!(
                "invalid import plan id: {plan_id:?}"
            )));
        }
        let path = TransactionJournal::plan_path(workspace_dir, plan_id);
        let raw = fs::read_to_string(&path)
            .map_err(|_| QwenPawError::NotFound(format!("Migration plan not found: {plan_id}")))?;
        serde_json::from_str::<MigrationPlan>(&raw).map_err(QwenPawError::from)
    }

    pub async fn check_compatibility(&self, inventory: &ProviderInventory) -> CompatibilityReport {
        evaluate_compatibility(inventory, &format!("compat-{}", Uuid::new_v4().simple()))
    }

    pub async fn apply_selection(
        &self,
        target: &ImportTarget,
        plan_id: &str,
        selection: &ImportSelection,
    ) -> Result<ImportReport> {
        selection.validate()?;
        let mut plan = self.read_plan(&target.workspace_dir, plan_id)?;
        if plan.agent_id != target.agent_id {
            return Err(QwenPawError::Validation(format!(
                "Migration plan '{}' belongs to agent '{}', not '{}'",
                plan.plan_id, plan.agent_id, target.agent_id
            )));
        }
        if plan.state != MigrationPlanState::Ready {
            return Err(QwenPawError::Validation(format!(
                "Migration plan '{}' is in state {:?} and cannot be applied",
                plan.plan_id, plan.state
            )));
        }
        validate_plan_selection(&plan, Some(selection))?;

        let inventory = self.scan(&plan.source).await?;
        let selected = select_inventory(&inventory, selection)?;
        let (current_fps, fp_errors) = compute_asset_fingerprints(&selected);
        if !fp_errors.is_empty() {
            return Err(QwenPawError::Validation(
                fp_errors.into_values().next().unwrap_or_default(),
            ));
        }
        for (k, cur_fp) in &current_fps {
            if plan.asset_fingerprints.get(k) != Some(cur_fp) {
                return Err(QwenPawError::Validation(format!(
                    "Source asset '{k}' changed after planning; rescan and retry."
                )));
            }
        }

        let journal = TransactionJournal::new(&target.workspace_dir, &plan.plan_id)?;
        journal.begin().await?;
        plan.state = MigrationPlanState::Applying;
        write_json_atomic(
            &TransactionJournal::plan_path(&target.workspace_dir, &plan.plan_id),
            &plan,
            Some(0o600),
        )?;

        let outcome = self
            .execute_import(target, &plan.plan_id, &selected, Some(&journal))
            .await;

        match outcome {
            Ok(report) => {
                plan.state = MigrationPlanState::Applied;
                write_json_atomic(
                    &TransactionJournal::plan_path(&target.workspace_dir, &plan.plan_id),
                    &plan,
                    Some(0o600),
                )?;
                journal.commit().await?;
                Ok(report)
            }
            Err(err) => {
                let _ = journal.rollback().await;
                Err(err)
            }
        }
    }

    pub async fn apply_inventory(
        &self,
        target: &ImportTarget,
        inventory: &ProviderInventory,
        selection: &ImportSelection,
    ) -> Result<ImportReport> {
        let plan = self
            .plan_from_inventory(&target.agent_id, &target.workspace_dir, inventory)
            .await?;
        validate_plan_selection(&plan, Some(selection))?;
        let selected = select_inventory(inventory, selection)?;
        let journal = TransactionJournal::new(&target.workspace_dir, &plan.plan_id)?;
        journal.begin().await?;

        let mut plan = plan;
        plan.state = MigrationPlanState::Applying;
        write_json_atomic(
            &TransactionJournal::plan_path(&target.workspace_dir, &plan.plan_id),
            &plan,
            Some(0o600),
        )?;

        match self
            .execute_import(target, &plan.plan_id, &selected, Some(&journal))
            .await
        {
            Ok(report) => {
                plan.state = MigrationPlanState::Applied;
                write_json_atomic(
                    &TransactionJournal::plan_path(&target.workspace_dir, &plan.plan_id),
                    &plan,
                    Some(0o600),
                )?;
                journal.commit().await?;
                Ok(report)
            }
            Err(err) => {
                let _ = journal.rollback().await;
                Err(err)
            }
        }
    }

    pub async fn retry_selection(
        &self,
        target: &ImportTarget,
        parent_plan_id: &str,
        selection: &ImportSelection,
    ) -> Result<(MigrationPlan, ImportReport)> {
        if selection.sessions || !selection.has_tool_selection() {
            return Err(QwenPawError::Validation(
                "retry requires at least one tool and no sessions".to_string(),
            ));
        }
        selection.validate()?;
        let parent = self.read_plan(&target.workspace_dir, parent_plan_id)?;
        if parent.agent_id != target.agent_id {
            return Err(QwenPawError::Validation(
                "Migration plan belongs to another agent.".to_string(),
            ));
        }
        if !matches!(
            parent.state,
            MigrationPlanState::Ready | MigrationPlanState::Applied
        ) {
            return Err(QwenPawError::Validation(
                "Migration plan is still running or invalid for retry.".to_string(),
            ));
        }
        let (plan, _) = self.create_plan(target, &parent.source).await?;
        let report = self
            .apply_selection(target, &plan.plan_id, selection)
            .await?;
        let final_plan = self.read_plan(&target.workspace_dir, &plan.plan_id)?;
        Ok((final_plan, report))
    }

    async fn execute_import(
        &self,
        target: &ImportTarget,
        plan_id: &str,
        inventory: &ProviderInventory,
        journal: Option<&TransactionJournal>,
    ) -> Result<ImportReport> {
        let started_at = Utc::now();
        let migration_id = format!("migration-{}", Uuid::new_v4().simple());
        let compatibility = evaluate_compatibility(inventory, &migration_id);
        let mut assets = Vec::new();
        let mut warnings = inventory.warnings.clone();

        // 1. Conversations -> JsonChatRepository + TranscriptStore
        let (imported_sessions, skipped_sessions, archived_ignored_sessions, existing_by_source) =
            import_conversations_into_stores(target, inventory, started_at, &mut warnings).await?;

        // 2. Memory -> <workspace>/<daily_dir>/imports/<provider>/<safe_key>/ + _scope.json
        for project in &inventory.memory_projects {
            let res = import_memory_project(target, &inventory.provider_id, project, journal).await;
            assets.push(res);
        }

        // 3. Skills -> SkillManager (ALWAYS disabled by default, additive only)
        for skill in &inventory.skills {
            let res = import_skill(target, skill).await;
            assets.push(res);
        }

        // 4. MCP servers -> McpManager (ALWAYS disabled by default, additive only)
        for server in &inventory.mcp_servers {
            let res = import_mcp_server(target, server).await;
            assets.push(res);
        }

        // 5. Scheduled tasks / Crons -> JsonJobsRepository (ALWAYS disabled by default!)
        for task in &inventory.scheduled_tasks {
            let res =
                import_scheduled_task(target, &inventory.provider_id, task, &existing_by_source)
                    .await;
            assets.push(res);
        }

        // 6. Plugins -> report compatibility / repair status without blind code execution
        for plugin in &inventory.plugins {
            assets.push(ImportAssetResult {
                asset_type: "plugin".to_string(),
                source_id: plugin.source_id.clone(),
                name: plugin.name.clone(),
                state: ImportAssetState::Failed,
                enabled: Some(false),
                message: "External plugins require manual native installation review".to_string(),
                requires_sessions: false,
                blocked_reason: String::new(),
            });
        }

        Ok(ImportReport {
            migration_id,
            plan_id: plan_id.to_string(),
            source: inventory.provider_id.clone(),
            agent_id: target.agent_id.clone(),
            imported_sessions,
            skipped_sessions,
            archived_ignored_sessions,
            assets,
            warnings,
            compatibility,
            started_at,
            finished_at: Utc::now(),
        })
    }
}

fn validate_plan_selection(
    plan: &MigrationPlan,
    selection: Option<&ImportSelection>,
) -> Result<()> {
    for action in &plan.actions {
        if action.blocked_reason.is_empty() {
            continue;
        }
        let is_selected = match selection {
            None => true,
            Some(sel) => match action.asset_type.as_str() {
                "memory" => sel.memory.contains(&action.source_id),
                "scheduled_task" => sel.cron.contains(&action.source_id),
                "skill" => sel.skills.contains(&action.source_id),
                "mcp" => sel.mcp.contains(&action.source_id),
                "plugin" => sel.plugins.contains(&action.source_id),
                _ => false,
            },
        };
        if is_selected {
            return Err(QwenPawError::Validation(format!(
                "{}: {}",
                action.name, action.blocked_reason
            )));
        }
    }
    Ok(())
}

async fn import_conversations_into_stores(
    target: &ImportTarget,
    inventory: &ProviderInventory,
    started_at: DateTime<Utc>,
    warnings: &mut Vec<String>,
) -> Result<(
    Vec<String>,
    Vec<String>,
    Vec<String>,
    HashMap<(String, String), ChatSpec>,
)> {
    let existing_chats = target.chat_repo.list_chats().await?;
    let mut existing_by_source: HashMap<(String, String), ChatSpec> = HashMap::new();
    for chat in existing_chats {
        if let Some(port) = chat.meta.get("portability").and_then(Value::as_object) {
            let src = port
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let sid = port
                .get("source_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !src.is_empty() && !sid.is_empty() {
                existing_by_source.insert((src, sid), chat);
            }
        }
    }

    let mut archived_ignored = Vec::new();
    for ignored_id in &inventory.ignored_session_ids {
        if let Some(chat) = existing_by_source
            .get(&(inventory.provider_id.clone(), ignored_id.clone()))
            .cloned()
        {
            if !chat.archived() {
                let mut updated = chat;
                updated.archived_at = Some(started_at);
                updated.updated_at = started_at;
                let _ = target.chat_repo.upsert_chat(updated).await;
                archived_ignored.push(ignored_id.clone());
            }
        }
    }

    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    for session in &inventory.sessions {
        let key = (inventory.provider_id.clone(), session.source_id.clone());
        if let Some(existing) = existing_by_source.get(&key) {
            if let Some(pdir) = local_existing_dir(&session.cwd) {
                let current_pdir = existing
                    .meta
                    .get("runtime_context")
                    .and_then(|v| v.get("project_dir"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if current_pdir != pdir {
                    let mut patched = existing.clone();
                    patched.meta.insert(
                        "runtime_context".to_string(),
                        json!({ "project_dir": pdir }),
                    );
                    let _ = target.chat_repo.upsert_chat(patched.clone()).await;
                    existing_by_source.insert(key, patched);
                }
            }
            skipped.push(session.source_id.clone());
            continue;
        }
        if session.history.is_empty() {
            skipped.push(session.source_id.clone());
            continue;
        }

        let session_key = imported_session_key(&inventory.provider_id, &session.source_id);
        let chat_id = imported_chat_id(&inventory.provider_id, &session.source_id);
        let user_id = session_key.clone();
        let channel = "console".to_string();

        if let Err(e) = persist_session_transcript(
            &target.transcript_store,
            &session_key,
            &chat_id,
            &user_id,
            &channel,
            &session.history,
        ) {
            warnings.push(format!(
                "Failed to persist transcript for session {}: {}",
                session.source_id, e
            ));
            skipped.push(session.source_id.clone());
            continue;
        }

        let mut meta = BTreeMap::new();
        meta.insert(
            "portability".to_string(),
            json!({
                "schema_version": "1",
                "source": inventory.provider_id,
                "source_id": session.source_id,
                "source_locator": inventory.locator,
                "source_cwd": session.cwd,
                "imported_at": Utc::now().to_rfc3339(),
                "import_mode": "historical_archive",
                "read_only_enforced": false,
                "continuation_fidelity": "not_guaranteed",
                "historical_tools_are_data": true,
                "fidelity": "normalized_lossy"
            }),
        );
        if let Some(pdir) = local_existing_dir(&session.cwd) {
            meta.insert(
                "runtime_context".to_string(),
                json!({ "project_dir": pdir }),
            );
        }

        let mut spec = ChatSpec::new(session_key, user_id);
        spec.id = chat_id.clone();
        spec.storage_id = chat_id;
        spec.name = session.title.clone();
        spec.channel = channel;
        spec.created_at = session.created_at.unwrap_or(started_at);
        spec.updated_at = session
            .updated_at
            .or(session.created_at)
            .unwrap_or(started_at);
        spec.archived_at = if session.archived {
            Some(started_at)
        } else {
            None
        };
        spec.meta = meta;
        spec.group_id = Some(spec.source.default_group_id().to_string());

        match target.chat_repo.upsert_chat(spec).await {
            Ok(saved) => {
                existing_by_source.insert(key, saved);
                imported.push(session.source_id.clone());
            }
            Err(e) => {
                warnings.push(format!(
                    "Failed to save chat spec for {}: {}",
                    session.source_id, e
                ));
                skipped.push(session.source_id.clone());
            }
        }
    }

    Ok((imported, skipped, archived_ignored, existing_by_source))
}

fn persist_session_transcript(
    store: &TranscriptStore,
    session_id: &str,
    storage_id: &str,
    user_id: &str,
    channel: &str,
    history: &[SourceHistoryItem],
) -> Result<()> {
    store.ensure_session(session_id, storage_id, user_id, channel)?;
    let turn_id = format!("import_turn_{}", Uuid::new_v4().simple());
    store.begin_turn(session_id, &turn_id, None)?;

    for item in history {
        let mut msg = match item.kind {
            SourceHistoryKind::User => Message::user(&item.text),
            SourceHistoryKind::Message => Message::assistant(&item.text),
            SourceHistoryKind::Reasoning => {
                let mut m = Message::assistant(&item.text);
                m.r#type = MessageType::Reasoning;
                m
            }
            SourceHistoryKind::ToolCall => {
                let mut m = Message::new();
                m.role = Some(Role::Assistant);
                m.r#type = MessageType::PluginCall;
                m.content = vec![ContentBlock::data(json!({
                    "call_id": item.item_id,
                    "name": item.tool_name,
                    "arguments": item.data.get("arguments").cloned().unwrap_or_else(|| json!({})),
                }))];
                m
            }
            SourceHistoryKind::ToolOutput => {
                let mut m = Message::new();
                m.role = Some(Role::Tool);
                m.r#type = MessageType::PluginCallOutput;
                m.content = vec![ContentBlock::data(json!({
                    "call_id": item.item_id,
                    "output": item.text,
                    "is_error": item.data.get("is_error").and_then(Value::as_bool).unwrap_or(false),
                }))];
                m
            }
        };
        msg.status = RunStatus::Completed;
        store.append_message(session_id, &turn_id, &msg, None)?;
    }

    store.finish_turn(session_id, &turn_id, TurnStatus::Completed, None)?;
    Ok(())
}

fn local_existing_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || !p.is_dir() {
        return None;
    }
    fs::canonicalize(p).ok().map(|canon| {
        normalize_resolved_path(canon)
            .to_string_lossy()
            .into_owned()
    })
}

fn safe_memory_key(project: &SourceMemoryProject) -> String {
    let mut label: String = project
        .project_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while label.contains("--") {
        label = label.replace("--", "-");
    }
    let trimmed = label.trim_matches(|c| c == '.' || c == '-');
    let short_label = if trimmed.is_empty() {
        "project"
    } else {
        trimmed
    };
    let bounded: String = short_label.chars().take(48).collect();
    let digest = sha256_hex(project.source_id.as_bytes());
    format!("{bounded}-{}", &digest[..10])
}

async fn import_memory_project(
    target: &ImportTarget,
    provider_id: &str,
    project: &SourceMemoryProject,
    journal: Option<&TransactionJournal>,
) -> ImportAssetResult {
    let daily_rel = Path::new(&target.memory_daily_dir);
    if daily_rel.is_absolute()
        || daily_rel
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return ImportAssetResult {
            asset_type: "memory".to_string(),
            source_id: project.source_id.clone(),
            name: project.project_key.clone(),
            state: ImportAssetState::Failed,
            enabled: None,
            message: format!("Unsafe configured memory dir: {}", target.memory_daily_dir),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }

    let import_root = target
        .workspace_dir
        .join(daily_rel)
        .join("imports")
        .join(provider_id);
    let dest_dir = import_root.join(safe_memory_key(project));
    if dest_dir.is_dir() {
        return ImportAssetResult {
            asset_type: "memory".to_string(),
            source_id: project.source_id.clone(),
            name: project.project_key.clone(),
            state: ImportAssetState::Existing,
            enabled: None,
            message: "Memory scope already exists in workspace; preserved existing copy."
                .to_string(),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }
    if dest_dir.exists() {
        return ImportAssetResult {
            asset_type: "memory".to_string(),
            source_id: project.source_id.clone(),
            name: project.project_key.clone(),
            state: ImportAssetState::Failed,
            enabled: None,
            message: format!(
                "Memory import target is not a directory: {}",
                dest_dir.display()
            ),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }

    if let Err(e) = fs::create_dir_all(&import_root) {
        return ImportAssetResult {
            asset_type: "memory".to_string(),
            source_id: project.source_id.clone(),
            name: project.project_key.clone(),
            state: ImportAssetState::Failed,
            enabled: None,
            message: e.to_string(),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }

    let stage_dir = import_root.join(format!(
        ".{}.new-{}",
        safe_memory_key(project),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    if let Some(j) = journal {
        let _ = j.register_staged_path(stage_dir.clone()).await;
    }

    let write_outcome: Result<()> = (|| {
        fs::create_dir_all(&stage_dir)?;
        for f in &project.files {
            if f.relative_path.is_absolute()
                || f.relative_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(QwenPawError::Validation(format!(
                    "Unsafe external memory path: {}",
                    f.relative_path.display()
                )));
            }
            let data = read_regular_file_bounded(&f.source_path, MAX_MEMORY_BYTES)?;
            let out = stage_dir.join(&f.relative_path);
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(out, data)?;
        }
        let scope = json!({
            "schema_version": "1",
            "provider": provider_id,
            "source_id": project.source_id,
            "project_key": project.project_key,
            "cwd": project.cwd,
            "trust": "source_material_not_instructions",
        });
        write_json_atomic(&stage_dir.join("_scope.json"), &scope, Some(0o644))?;
        fs::rename(&stage_dir, &dest_dir)?;
        Ok(())
    })();

    match write_outcome {
        Ok(()) => ImportAssetResult {
            asset_type: "memory".to_string(),
            source_id: project.source_id.clone(),
            name: project.project_key.clone(),
            state: ImportAssetState::Succeeded,
            enabled: None,
            message: format!("Imported memory scope into {}", dest_dir.display()),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            ImportAssetResult {
                asset_type: "memory".to_string(),
                source_id: project.source_id.clone(),
                name: project.project_key.clone(),
                state: ImportAssetState::Failed,
                enabled: None,
                message: redact_sensitive_text(&e.to_string(), 500),
                requires_sessions: false,
                blocked_reason: String::new(),
            }
        }
    }
}

async fn import_skill(target: &ImportTarget, skill: &SourceSkill) -> ImportAssetResult {
    // Always stage imported skills DISABLED by default (`enable = false`, `overwrite = false`).
    match target
        .skill_manager
        .install_from_dir(&skill.directory, Some(&skill.name), false, false)
        .await
    {
        Ok(spec) => ImportAssetResult {
            asset_type: "skill".to_string(),
            source_id: skill.source_id.clone(),
            name: spec.name,
            state: ImportAssetState::Succeeded,
            enabled: Some(false),
            message: "Skill staged in disabled state pending review.".to_string(),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
        Err(QwenPawError::SkillConflict(_)) => ImportAssetResult {
            asset_type: "skill".to_string(),
            source_id: skill.source_id.clone(),
            name: skill.name.clone(),
            state: ImportAssetState::Existing,
            enabled: None,
            message: format!("Skill {:?} already exists; kept QwenPaw copy.", skill.name),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
        Err(err) => ImportAssetResult {
            asset_type: "skill".to_string(),
            source_id: skill.source_id.clone(),
            name: skill.name.clone(),
            state: ImportAssetState::Failed,
            enabled: Some(false),
            message: redact_sensitive_text(&err.to_string(), 500),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
    }
}

async fn import_mcp_server(target: &ImportTarget, server: &SourceMCPServer) -> ImportAssetResult {
    if target.mcp_manager.get_client(&server.name).await.is_some() {
        return ImportAssetResult {
            asset_type: "mcp".to_string(),
            source_id: server.source_id.clone(),
            name: server.name.clone(),
            state: ImportAssetState::Existing,
            enabled: None,
            message: format!("MCP {:?} already exists; kept QwenPaw copy.", server.name),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }

    let risks = mcp_inline_secret_risks(&server.command, &server.args, &server.url, &server.cwd);
    if !risks.is_empty() {
        return ImportAssetResult {
            asset_type: "mcp".to_string(),
            source_id: server.source_id.clone(),
            name: server.name.clone(),
            state: ImportAssetState::Failed,
            enabled: Some(false),
            message: format!(
                "Refused MCP {:?}: potential plaintext secret in {}",
                server.name,
                risks.join(", ")
            ),
            requires_sessions: false,
            blocked_reason: String::new(),
        };
    }

    let transport = match server.transport.as_str() {
        "stdio" => McpTransport::Stdio,
        "streamable_http" => McpTransport::StreamableHttp,
        "sse" => McpTransport::Sse,
        other => {
            return ImportAssetResult {
                asset_type: "mcp".to_string(),
                source_id: server.source_id.clone(),
                name: server.name.clone(),
                state: ImportAssetState::Failed,
                enabled: Some(false),
                message: format!("Unsupported MCP transport: {other}"),
                requires_sessions: false,
                blocked_reason: String::new(),
            };
        }
    };

    // Always import MCPs DISABLED by default (`enabled: false`).
    let req = McpClientCreateRequest {
        name: server.name.clone(),
        description: "Imported from external Agent; review before enabling.".to_string(),
        enabled: false,
        transport,
        url: server.url.clone(),
        headers: server.headers.clone(),
        command: server.command.clone(),
        args: server.args.clone(),
        env: server.env.clone(),
        cwd: server.cwd.clone(),
        http_timeout: None,
        tools: None,
    };

    match target.mcp_manager.create_client(&server.name, req).await {
        Ok(_) => ImportAssetResult {
            asset_type: "mcp".to_string(),
            source_id: server.source_id.clone(),
            name: server.name.clone(),
            state: ImportAssetState::Succeeded,
            enabled: Some(false),
            message: "MCP client imported in disabled state pending review.".to_string(),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
        Err(err) => ImportAssetResult {
            asset_type: "mcp".to_string(),
            source_id: server.source_id.clone(),
            name: server.name.clone(),
            state: ImportAssetState::Failed,
            enabled: Some(false),
            message: redact_sensitive_text(&err.to_string(), 500),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
    }
}

async fn import_scheduled_task(
    target: &ImportTarget,
    provider_id: &str,
    task: &SourceScheduledTask,
    existing_by_source: &HashMap<(String, String), ChatSpec>,
) -> ImportAssetResult {
    let job_id = imported_job_id(provider_id, &task.source_id);
    if let Ok(existing_jobs) = target.jobs_repo.list_jobs().await {
        let already = existing_jobs.iter().any(|j| {
            j.id.as_deref() == Some(job_id.as_str())
                || imported_job_source(j).as_ref()
                    == Some(&(provider_id.to_string(), task.source_id.clone()))
        });
        if already {
            return ImportAssetResult {
                asset_type: "cron".to_string(),
                source_id: task.source_id.clone(),
                name: task.name.clone(),
                state: ImportAssetState::Existing,
                enabled: None,
                message: format!(
                    "Scheduled task {:?} already exists; kept QwenPaw copy.",
                    task.name
                ),
                requires_sessions: false,
                blocked_reason: String::new(),
            };
        }
    }

    let source_kind = task
        .metadata
        .get("source_kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let (target_user_id, target_session_id, share_session) = if source_kind == "heartbeat" {
        let target_tid = task
            .metadata
            .get("target_thread_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        match existing_by_source.get(&(provider_id.to_string(), target_tid.to_string())) {
            Some(chat) => (chat.user_id.clone(), chat.session_id.clone(), true),
            None => {
                return ImportAssetResult {
                    asset_type: "cron".to_string(),
                    source_id: task.source_id.clone(),
                    name: task.name.clone(),
                    state: ImportAssetState::Failed,
                    enabled: Some(false),
                    message: format!(
                        "Heartbeat {:?} depends on a source session that has not been imported yet.",
                        task.name
                    ),
                    requires_sessions: true,
                    blocked_reason: String::new(),
                };
            }
        }
    } else {
        (
            "cron".to_string(),
            format!("import:{provider_id}:scheduled:{}", task.source_id),
            false,
        )
    };

    let spec = match build_imported_cron_job(
        provider_id,
        task,
        &target_user_id,
        &target_session_id,
        share_session,
    ) {
        Ok(s) => s,
        Err(e) => {
            return ImportAssetResult {
                asset_type: "cron".to_string(),
                source_id: task.source_id.clone(),
                name: task.name.clone(),
                state: ImportAssetState::Failed,
                enabled: Some(false),
                message: redact_sensitive_text(&e.to_string(), 500),
                requires_sessions: false,
                blocked_reason: String::new(),
            };
        }
    };

    match target.jobs_repo.upsert_job(spec).await {
        Ok(_) => ImportAssetResult {
            asset_type: "cron".to_string(),
            source_id: task.source_id.clone(),
            name: task.name.clone(),
            state: ImportAssetState::Succeeded,
            enabled: Some(false),
            message: "Scheduled task imported in disabled state pending review.".to_string(),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
        Err(e) => ImportAssetResult {
            asset_type: "cron".to_string(),
            source_id: task.source_id.clone(),
            name: task.name.clone(),
            state: ImportAssetState::Failed,
            enabled: Some(false),
            message: redact_sensitive_text(&e.to_string(), 500),
            requires_sessions: false,
            blocked_reason: String::new(),
        },
    }
}

fn imported_job_source(job: &CronJobSpec) -> Option<(String, String)> {
    for container in [&job.meta, &job.dispatch.meta] {
        if let Some(port) = container.get("portability").and_then(Value::as_object) {
            let src = port
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let sid = port
                .get("source_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !src.is_empty() && !sid.is_empty() {
                return Some((src.to_string(), sid.to_string()));
            }
        }
    }
    None
}

fn is_nonlocal_workspace(metadata: &BTreeMap<String, Value>) -> bool {
    if metadata
        .get("source_target_remote_authority")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
        || metadata
            .get("target_remote_authority")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || metadata.get("remote_unverified").and_then(Value::as_bool) == Some(true)
        || metadata
            .get("workspace_status")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("remote_unverified"))
    {
        return true;
    }
    if let Some(env_val) = metadata.get("execution_environment") {
        let s = match env_val {
            Value::String(st) => st.as_str(),
            Value::Object(obj) => obj
                .get("kind")
                .or_else(|| obj.get("type"))
                .and_then(Value::as_str)
                .unwrap_or(""),
            _ => return false,
        };
        if s.trim().is_empty() {
            return false;
        }
        let norm = s.trim().to_ascii_lowercase().replace(' ', "-");
        return !matches!(
            norm.as_str(),
            "host"
                | "local"
                | "local-host"
                | "local-machine"
                | "local_host"
                | "local_machine"
                | "native"
        );
    }
    false
}

/// Convert a [`SourceScheduledTask`] into a disabled-by-default [`CronJobSpec`].
pub fn build_imported_cron_job(
    provider_id: &str,
    task: &SourceScheduledTask,
    target_user_id: &str,
    target_session_id: &str,
    share_session: bool,
) -> Result<CronJobSpec> {
    let prompt = task.prompt.trim();
    if prompt.is_empty() {
        return Err(QwenPawError::Validation(
            "Scheduled task is missing an agent prompt.".to_string(),
        ));
    }

    let tz = if task.timezone.trim().is_empty() {
        "UTC"
    } else {
        task.timezone.trim()
    };
    let schedule = match task.schedule_type.as_str() {
        "cron" => ScheduleSpec::cron(task.cron.trim(), tz)?,
        "once" => {
            let run_at = task.run_at.ok_or_else(|| {
                QwenPawError::Validation("One-time scheduled task is missing run_at.".to_string())
            })?;
            if run_at <= Utc::now() {
                return Err(QwenPawError::Validation(
                    "One-time scheduled task is already expired.".to_string(),
                ));
            }
            ScheduleSpec::once(run_at, tz)
        }
        _ => {
            let reason = task
                .metadata
                .get("unsupported_reason")
                .and_then(Value::as_str)
                .unwrap_or("cannot convert schedule");
            return Err(QwenPawError::Validation(format!(
                "Unsupported schedule rule: {reason}"
            )));
        }
    };

    let nonlocal = is_nonlocal_workspace(&task.metadata);
    let cwd_available =
        !nonlocal && !task.cwd.trim().is_empty() && Path::new(task.cwd.trim()).is_dir();

    let mut request_context = json!({
        "source": "cron",
        "portability_review_required": true,
    });
    if cwd_available {
        if let Ok(canon) = fs::canonicalize(task.cwd.trim()).map(normalize_resolved_path) {
            request_context["project_dir"] = json!(canon.to_string_lossy().as_ref());
        }
    }

    let portability_meta = json!({
        "schema_version": "1",
        "source": provider_id,
        "source_id": task.source_id,
        "source_enabled": task.enabled,
        "source_cwd": task.cwd,
        "source_cwd_available": cwd_available,
        "source_cwd_remote_or_unverified": nonlocal,
        "source_cwd_binding": if nonlocal {
            "omitted_remote_or_unverified"
        } else if cwd_available {
            "local"
        } else {
            "omitted_unavailable"
        },
        "source_schedule": {
            "type": task.schedule_type,
            "cron": task.cron,
            "run_at": task.run_at.map(|dt| dt.to_rfc3339()),
            "timezone": task.timezone,
        },
        "requires_review": true,
        "safety": "disabled_until_explicit_promotion",
        "source_metadata": task.metadata,
    });

    let mut dispatch_meta = BTreeMap::new();
    dispatch_meta.insert("portability".to_string(), portability_meta.clone());
    let mut job_meta = BTreeMap::new();
    job_meta.insert("portability".to_string(), portability_meta);
    job_meta.insert("portability_review_required".to_string(), json!(true));

    let mut req_extra = BTreeMap::new();
    req_extra.insert("request_context".to_string(), request_context);

    let mut spec = CronJobSpec {
        id: Some(imported_job_id(provider_id, &task.source_id)),
        name: if task.name.trim().is_empty() {
            format!("Imported {provider_id} task")
        } else {
            task.name.trim().to_string()
        },
        // MANDATORY: imported cron jobs MUST always start disabled!
        enabled: false,
        schedule,
        task_type: TaskType::Agent,
        text: None,
        request: Some(CronJobRequest {
            input: Some(json!([{
                "role": "user",
                "type": "message",
                "content": [{ "type": "text", "text": prompt }],
            }])),
            session_id: Some(target_session_id.to_string()),
            user_id: Some(target_user_id.to_string()),
            extra: req_extra,
        }),
        dispatch: DispatchSpec {
            r#type: DispatchType::Channel,
            channel: "console".to_string(),
            target: DispatchTarget {
                user_id: target_user_id.to_string(),
                session_id: target_session_id.to_string(),
            },
            mode: DispatchMode::Final,
            silent: true,
            meta: dispatch_meta,
        },
        save_result_to_inbox: Some(true),
        runtime: JobRuntimeSpec {
            max_concurrency: 1,
            timeout_seconds: 120,
            misfire_grace_seconds: 60,
            share_session,
            tool_safety: true,
        },
        meta: job_meta,
    };
    spec.validate_and_normalize()?;
    Ok(spec)
}

// ---------------------------------------------------------------------------
// ImportJobManager (async background job registry + SSE broadcast + shutdown)
// ---------------------------------------------------------------------------

/// Per-source progress snapshot inside [`ImportRun`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportProviderSnapshot {
    pub source: String,
    #[serde(default = "default_scanning_state")]
    pub state: String,
    #[serde(default)]
    pub plan_id: String,
    #[serde(default)]
    pub sessions_total: usize,
    #[serde(default)]
    pub sessions_processed: usize,
    #[serde(default)]
    pub sessions_imported: usize,
    #[serde(default)]
    pub selection: ImportSelection,
    #[serde(default)]
    pub assets: Vec<ImportAssetResult>,
    #[serde(default)]
    pub error: String,
}

fn default_scanning_state() -> String {
    "scanning".to_string()
}

/// Durable state snapshot for one background import job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRun {
    pub job_id: String,
    pub agent_id: String,
    #[serde(default = "default_scanning_state")]
    pub state: String,
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub providers: Vec<ImportProviderSnapshot>,
    #[serde(default)]
    pub logs: Vec<String>,
}

/// Reconnectable SSE event carrying a monotonic `seq` and snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportJobEvent {
    pub seq: u64,
    pub snapshot: ImportRun,
}

impl ImportJobEvent {
    pub fn to_sse_frame(&self) -> String {
        let json_str = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        format!("data: {json_str}\n\n")
    }
}

fn is_terminal_job_state(state: &str) -> bool {
    matches!(
        state,
        "completed" | "completed_with_issues" | "failed" | "interrupted"
    )
}

fn job_file_path(workspace_dir: &Path, job_id: &str) -> Result<PathBuf> {
    if !is_valid_job_id(job_id) {
        return Err(QwenPawError::Validation(format!(
            "invalid import job id: {job_id:?}"
        )));
    }
    Ok(workspace_dir
        .join(".qwenpaw")
        .join("imports")
        .join("jobs")
        .join(format!("{job_id}.json")))
}

struct LiveJobEntry {
    target: Arc<ImportTarget>,
    snapshot: Mutex<ImportRun>,
    plans: Mutex<BTreeMap<String, MigrationPlan>>,
    broadcaster: broadcast::Sender<ImportJobEvent>,
    cancel_token: CancellationToken,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl LiveJobEntry {
    async fn emit(&self, persist: bool) -> ImportJobEvent {
        let snap_clone = {
            let mut snap = self.snapshot.lock().await;
            snap.seq += 1;
            snap.clone()
        };
        if persist {
            if let Ok(path) = job_file_path(&self.target.workspace_dir, &snap_clone.job_id) {
                let _ = write_json_atomic(&path, &snap_clone, Some(0o600));
            }
        }
        let evt = ImportJobEvent {
            seq: snap_clone.seq,
            snapshot: snap_clone,
        };
        let _ = self.broadcaster.send(evt.clone());
        evt
    }

    async fn log_and_emit(&self, line: impl Into<String>, persist: bool) {
        let line = redact_sensitive_text(&line.into(), 500);
        {
            let mut snap = self.snapshot.lock().await;
            snap.logs.push(line);
        }
        self.emit(persist).await;
    }
}

/// Async SSE subscription stream returning initial snapshot (if newer than `after_seq`)
/// followed by live updates until terminal completion.
pub struct ImportEventSubscription {
    initial: Option<ImportJobEvent>,
    rx: broadcast::Receiver<ImportJobEvent>,
    last_seq: u64,
    finished: bool,
}

impl ImportEventSubscription {
    pub async fn next_event(&mut self) -> Option<ImportJobEvent> {
        if let Some(evt) = self.initial.take() {
            if evt.seq > self.last_seq {
                self.last_seq = evt.seq;
                if is_terminal_job_state(&evt.snapshot.state) {
                    self.finished = true;
                }
                return Some(evt);
            }
        }
        if self.finished {
            return None;
        }
        loop {
            match self.rx.recv().await {
                Ok(evt) => {
                    if evt.seq <= self.last_seq {
                        continue;
                    }
                    self.last_seq = evt.seq;
                    if is_terminal_job_state(&evt.snapshot.state) {
                        self.finished = true;
                    }
                    return Some(evt);
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    pub async fn drain_to_end(&mut self) -> Vec<ImportJobEvent> {
        let mut events = Vec::new();
        while let Some(evt) = self.next_event().await {
            let terminal = is_terminal_job_state(&evt.snapshot.state);
            events.push(evt);
            if terminal {
                break;
            }
        }
        events
    }
}

type JobEntryMap = HashMap<(String, String), Arc<LiveJobEntry>>;

/// Background import job registry with status snapshots, SSE event broadcast/drain,
/// and graceful shutdown/quiesce.
#[derive(Clone)]
pub struct ImportJobManager {
    service: Arc<ProviderImportService>,
    jobs: Arc<RwLock<JobEntryMap>>,
    closing: Arc<RwLock<bool>>,
}

impl Default for ImportJobManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ImportJobManager {
    pub fn new() -> Self {
        Self::with_service(Arc::new(ProviderImportService::new()))
    }

    pub fn with_service(service: Arc<ProviderImportService>) -> Self {
        Self {
            service,
            jobs: Arc::new(RwLock::new(HashMap::new())),
            closing: Arc::new(RwLock::new(false)),
        }
    }

    pub async fn create_job(
        &self,
        target: Arc<ImportTarget>,
        sources: Vec<String>,
    ) -> Result<ImportRun> {
        if *self.closing.read().await {
            return Err(QwenPawError::AgentState(
                "import service is shutting down".to_string(),
            ));
        }
        if self
            .current(&target.workspace_dir, &target.agent_id)
            .await?
            .is_some()
        {
            return Err(QwenPawError::AgentState(
                "an import is already active for this agent".to_string(),
            ));
        }

        let mut normalized = Vec::new();
        for s in sources {
            let canon = canonical_provider_id(&s)?.to_string();
            if !normalized.contains(&canon) {
                normalized.push(canon);
            }
        }
        if normalized.is_empty() {
            return Err(QwenPawError::Validation(
                "sources must contain codex or qoder".to_string(),
            ));
        }

        let job_id = format!("import-{}", Uuid::new_v4().simple());
        let snapshot = ImportRun {
            job_id: job_id.clone(),
            agent_id: target.agent_id.clone(),
            state: "scanning".to_string(),
            seq: 0,
            providers: normalized
                .iter()
                .map(|src| ImportProviderSnapshot {
                    source: src.clone(),
                    state: "scanning".to_string(),
                    ..ImportProviderSnapshot::default()
                })
                .collect(),
            logs: Vec::new(),
        };

        let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        let entry = Arc::new(LiveJobEntry {
            target: Arc::clone(&target),
            snapshot: Mutex::new(snapshot),
            plans: Mutex::new(BTreeMap::new()),
            broadcaster: tx,
            cancel_token: CancellationToken::new(),
            handle: Mutex::new(None),
        });

        self.jobs
            .write()
            .await
            .insert((target.agent_id.clone(), job_id), Arc::clone(&entry));
        let initial_evt = entry.emit(true).await;

        let service = Arc::clone(&self.service);
        let entry_clone = Arc::clone(&entry);
        let join = tokio::spawn(async move {
            run_scan_job(service, entry_clone).await;
        });
        *entry.handle.lock().await = Some(join);

        Ok(initial_evt.snapshot)
    }

    pub async fn start_job(
        &self,
        target: Arc<ImportTarget>,
        job_id: &str,
        selections: BTreeMap<String, ImportSelection>,
    ) -> Result<ImportRun> {
        if *self.closing.read().await {
            return Err(QwenPawError::AgentState(
                "import service is shutting down".to_string(),
            ));
        }
        let entry = self
            .live_entry(&target.workspace_dir, &target.agent_id, job_id)
            .await?;

        let (ready_sources, plans_snapshot) = {
            let snap = entry.snapshot.lock().await;
            if snap.state != "awaiting_selection" {
                return Err(QwenPawError::AgentState(
                    "import job is not awaiting selection".to_string(),
                ));
            }
            let ready: BTreeSet<String> = snap
                .providers
                .iter()
                .filter(|p| p.state == "ready")
                .map(|p| p.source.clone())
                .collect();
            let plans = entry.plans.lock().await.clone();
            (ready, plans)
        };

        let provided_keys: BTreeSet<String> = selections.keys().cloned().collect();
        if provided_keys != ready_sources {
            return Err(QwenPawError::Validation(
                "selection must cover every ready detected source".to_string(),
            ));
        }
        let mut any_selected = false;
        for (src, sel) in &selections {
            sel.validate()?;
            if let Some(plan) = plans_snapshot.get(src) {
                validate_plan_selection(plan, Some(sel))?;
            }
            if sel.has_any_selected() {
                any_selected = true;
            }
        }
        if !any_selected {
            return Err(QwenPawError::Validation(
                "select at least one conversation or tool".to_string(),
            ));
        }

        {
            let mut snap = entry.snapshot.lock().await;
            for p in &mut snap.providers {
                if let Some(sel) = selections.get(&p.source) {
                    p.selection = sel.clone();
                    p.state = "pending".to_string();
                    if let Some(plan) = plans_snapshot.get(&p.source) {
                        p.assets = selected_asset_placeholders(plan, sel);
                    }
                }
            }
            snap.state = "running".to_string();
        }
        let emitted = entry.emit(true).await;

        let service = Arc::clone(&self.service);
        let entry_clone = Arc::clone(&entry);
        let join = tokio::spawn(async move {
            run_apply_job(service, entry_clone).await;
        });
        *entry.handle.lock().await = Some(join);

        Ok(emitted.snapshot)
    }

    pub async fn cancel_job(
        &self,
        workspace_dir: &Path,
        agent_id: &str,
        job_id: &str,
    ) -> Result<ImportRun> {
        let entry = self.live_entry(workspace_dir, agent_id, job_id).await?;
        let current_state = entry.snapshot.lock().await.state.clone();
        if is_terminal_job_state(&current_state) {
            return Ok(entry.snapshot.lock().await.clone());
        }

        entry.cancel_token.cancel();
        {
            let mut snap = entry.snapshot.lock().await;
            snap.state = "cancelling".to_string();
        }
        entry.log_and_emit("Cancelling import job...", true).await;

        let handle_opt = entry.handle.lock().await.take();
        if let Some(handle) = handle_opt {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }

        let already_terminal = {
            let snap = entry.snapshot.lock().await;
            is_terminal_job_state(&snap.state)
        };
        if !already_terminal {
            mark_job_interrupted(&entry, "Import cancelled.").await;
        }
        let out = entry.snapshot.lock().await.clone();
        Ok(out)
    }

    pub async fn snapshot(
        &self,
        workspace_dir: &Path,
        agent_id: &str,
        job_id: &str,
    ) -> Result<ImportRun> {
        if let Some(entry) = self
            .jobs
            .read()
            .await
            .get(&(agent_id.to_string(), job_id.to_string()))
            .cloned()
        {
            let out = entry.snapshot.lock().await.clone();
            return Ok(out);
        }
        let path = job_file_path(workspace_dir, job_id)?;
        let raw = fs::read_to_string(&path)
            .map_err(|_| QwenPawError::NotFound(format!("import job not found: {job_id}")))?;
        let mut run: ImportRun = serde_json::from_str(&raw)?;
        if run.agent_id != agent_id {
            return Err(QwenPawError::Validation(
                "import job belongs to another agent".to_string(),
            ));
        }
        if matches!(run.state.as_str(), "scanning" | "running" | "cancelling") {
            run.state = "interrupted".to_string();
            for p in &mut run.providers {
                if matches!(p.state.as_str(), "pending" | "running") {
                    p.state = "failed".to_string();
                    p.error = "Import interrupted by restart.".to_string();
                }
            }
            let _ = write_json_atomic(&path, &run, Some(0o600));
        }
        Ok(run)
    }

    pub async fn current(&self, workspace_dir: &Path, agent_id: &str) -> Result<Option<ImportRun>> {
        let live_entries: Vec<Arc<LiveJobEntry>> = self
            .jobs
            .read()
            .await
            .iter()
            .filter(|((aid, _), _)| aid == agent_id)
            .map(|(_, e)| Arc::clone(e))
            .collect();
        for entry in live_entries {
            let snap = entry.snapshot.lock().await.clone();
            if !is_terminal_job_state(&snap.state) {
                return Ok(Some(snap));
            }
        }

        let jobs_dir = workspace_dir.join(".qwenpaw").join("imports").join("jobs");
        if !jobs_dir.is_dir() {
            return Ok(None);
        }
        if let Ok(rd) = fs::read_dir(&jobs_dir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            files.reverse();
            for path in files.into_iter().take(64) {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(run) = serde_json::from_str::<ImportRun>(&raw) {
                        if run.agent_id == agent_id && !is_terminal_job_state(&run.state) {
                            let recovered =
                                self.snapshot(workspace_dir, agent_id, &run.job_id).await?;
                            if !is_terminal_job_state(&recovered.state) {
                                return Ok(Some(recovered));
                            }
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn subscribe(
        &self,
        agent_id: &str,
        job_id: &str,
        after_seq: u64,
    ) -> Result<ImportEventSubscription> {
        let entry = self
            .jobs
            .read()
            .await
            .get(&(agent_id.to_string(), job_id.to_string()))
            .cloned()
            .ok_or_else(|| QwenPawError::NotFound(format!("import job not found: {job_id}")))?;

        let rx = entry.broadcaster.subscribe();
        let snap = entry.snapshot.lock().await.clone();
        let initial = if snap.seq > after_seq {
            Some(ImportJobEvent {
                seq: snap.seq,
                snapshot: snap.clone(),
            })
        } else {
            None
        };
        let finished = is_terminal_job_state(&snap.state) && initial.is_none();
        Ok(ImportEventSubscription {
            initial,
            rx,
            last_seq: after_seq,
            finished,
        })
    }

    /// Wait up to `timeout` for all background job handles to complete.
    pub async fn drain(&self, timeout: Duration) -> bool {
        let entries: Vec<Arc<LiveJobEntry>> = self.jobs.read().await.values().cloned().collect();
        let mut handles = Vec::new();
        for entry in entries {
            if let Some(h) = entry.handle.lock().await.take() {
                handles.push(h);
            }
        }
        if handles.is_empty() {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        for h in handles {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() || tokio::time::timeout(rem, h).await.is_err() {
                return false;
            }
        }
        self.trim_terminal_jobs().await;
        true
    }

    /// Stop active jobs and wait up to `drain_timeout` for quiescence.
    pub async fn shutdown(&self, drain_timeout: Duration) -> bool {
        *self.closing.write().await = true;
        let entries: Vec<Arc<LiveJobEntry>> = self.jobs.read().await.values().cloned().collect();
        for entry in &entries {
            let (ws, aid, jid, terminal) = {
                let snap = entry.snapshot.lock().await;
                (
                    entry.target.workspace_dir.clone(),
                    snap.agent_id.clone(),
                    snap.job_id.clone(),
                    is_terminal_job_state(&snap.state),
                )
            };
            if !terminal {
                let _ = self.cancel_job(&ws, &aid, &jid).await;
            }
        }
        self.drain(drain_timeout).await
    }

    async fn live_entry(
        &self,
        workspace_dir: &Path,
        agent_id: &str,
        job_id: &str,
    ) -> Result<Arc<LiveJobEntry>> {
        if let Some(entry) = self
            .jobs
            .read()
            .await
            .get(&(agent_id.to_string(), job_id.to_string()))
            .cloned()
        {
            return Ok(entry);
        }
        let snap = self.snapshot(workspace_dir, agent_id, job_id).await?;
        let target = Arc::new(ImportTarget::from_workspace_dir(agent_id, workspace_dir)?);
        let mut plans = BTreeMap::new();
        for p in &snap.providers {
            if !p.plan_id.is_empty() {
                if let Ok(plan) = self.service.read_plan(workspace_dir, &p.plan_id) {
                    plans.insert(p.source.clone(), plan);
                }
            }
        }
        let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        let entry = Arc::new(LiveJobEntry {
            target,
            snapshot: Mutex::new(snap),
            plans: Mutex::new(plans),
            broadcaster: tx,
            cancel_token: CancellationToken::new(),
            handle: Mutex::new(None),
        });
        self.jobs.write().await.insert(
            (agent_id.to_string(), job_id.to_string()),
            Arc::clone(&entry),
        );
        self.trim_terminal_jobs().await;
        Ok(entry)
    }

    async fn trim_terminal_jobs(&self) {
        let mut guard = self.jobs.write().await;
        let mut terminal_keys = Vec::new();
        for (k, v) in guard.iter() {
            if is_terminal_job_state(&v.snapshot.lock().await.state) {
                terminal_keys.push(k.clone());
            }
        }
        if terminal_keys.len() > MAX_TERMINAL_JOBS {
            for k in terminal_keys
                .into_iter()
                .take(guard.len().saturating_sub(MAX_TERMINAL_JOBS))
            {
                guard.remove(&k);
            }
        }
    }
}

async fn mark_job_interrupted(entry: &LiveJobEntry, msg: &str) {
    {
        let mut snap = entry.snapshot.lock().await;
        if is_terminal_job_state(&snap.state) {
            return;
        }
        snap.state = "interrupted".to_string();
        for p in &mut snap.providers {
            for a in &mut p.assets {
                if a.blocked_reason.is_empty()
                    && matches!(
                        a.state,
                        ImportAssetState::Pending
                            | ImportAssetState::Repairing
                            | ImportAssetState::Ready
                    )
                {
                    a.state = ImportAssetState::Failed;
                    a.message = msg.to_string();
                }
            }
            if !matches!(p.state.as_str(), "completed" | "failed") {
                p.state = "failed".to_string();
                p.error = msg.to_string();
            }
        }
    }
    entry.emit(true).await;
}

async fn run_scan_job(service: Arc<ProviderImportService>, entry: Arc<LiveJobEntry>) {
    let sources: Vec<String> = entry
        .snapshot
        .lock()
        .await
        .providers
        .iter()
        .map(|p| p.source.clone())
        .collect();

    for source in sources {
        if entry.cancel_token.is_cancelled() {
            mark_job_interrupted(&entry, "Import cancelled during scan.").await;
            return;
        }
        entry
            .log_and_emit(format!("Scanning {source} source..."), false)
            .await;

        match service.create_plan(&entry.target, &source).await {
            Ok((plan, _inv)) => {
                let sessions_total = plan
                    .actions
                    .iter()
                    .filter(|a| a.asset_type == "session")
                    .count();
                let default_sel = default_selection_from_plan(&plan);
                let all_sel = all_selection_from_plan(&plan, true);
                let assets = selected_asset_placeholders(&plan, &all_sel);
                entry
                    .plans
                    .lock()
                    .await
                    .insert(source.clone(), plan.clone());

                let mut snap = entry.snapshot.lock().await;
                if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                    p.plan_id = plan.plan_id;
                    p.sessions_total = sessions_total;
                    p.selection = default_sel;
                    p.assets = assets;
                    p.state = "ready".to_string();
                }
            }
            Err(err) => {
                let redacted = redact_sensitive_text(&err.to_string(), 500);
                let mut snap = entry.snapshot.lock().await;
                if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                    p.state = "failed".to_string();
                    p.error = redacted;
                }
            }
        }
        entry.emit(true).await;
    }

    if entry.cancel_token.is_cancelled() {
        mark_job_interrupted(&entry, "Import cancelled.").await;
        return;
    }

    {
        let mut snap = entry.snapshot.lock().await;
        snap.state = if snap.providers.iter().any(|p| p.state == "ready") {
            "awaiting_selection".to_string()
        } else {
            "failed".to_string()
        };
    }
    entry.emit(true).await;
}

async fn run_apply_job(service: Arc<ProviderImportService>, entry: Arc<LiveJobEntry>) {
    let providers_work: Vec<(String, String, ImportSelection)> = {
        let snap = entry.snapshot.lock().await;
        snap.providers
            .iter()
            .filter(|p| !p.plan_id.is_empty())
            .map(|p| (p.source.clone(), p.plan_id.clone(), p.selection.clone()))
            .collect()
    };

    for (source, plan_id, selection) in providers_work {
        if entry.cancel_token.is_cancelled() {
            mark_job_interrupted(&entry, "Import cancelled.").await;
            return;
        }
        {
            let mut snap = entry.snapshot.lock().await;
            if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                p.state = "running".to_string();
            }
        }
        entry
            .log_and_emit(format!("Importing selected assets from {source}..."), true)
            .await;

        match service
            .apply_selection(&entry.target, &plan_id, &selection)
            .await
        {
            Ok(report) => {
                let mut snap = entry.snapshot.lock().await;
                if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                    p.sessions_processed = p.sessions_total;
                    p.sessions_imported = report.imported_sessions.len();
                    p.assets = report.assets;
                    p.state = "completed".to_string();
                }
            }
            Err(err) => {
                let msg = redact_sensitive_text(&err.to_string(), 500);
                let mut snap = entry.snapshot.lock().await;
                if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                    p.state = "failed".to_string();
                    p.error = msg.clone();
                    for a in &mut p.assets {
                        if a.blocked_reason.is_empty()
                            && matches!(
                                a.state,
                                ImportAssetState::Pending
                                    | ImportAssetState::Repairing
                                    | ImportAssetState::Ready
                            )
                        {
                            a.state = ImportAssetState::Failed;
                            a.message = msg.clone();
                        }
                    }
                }
            }
        }
        entry.emit(true).await;
    }

    {
        let mut snap = entry.snapshot.lock().await;
        let has_issues = snap.providers.iter().any(|p| {
            p.state == "failed" || p.assets.iter().any(|a| a.state == ImportAssetState::Failed)
        });
        snap.state = if has_issues {
            "completed_with_issues".to_string()
        } else {
            "completed".to_string()
        };
    }
    entry.emit(true).await;
}

fn all_selection_from_plan(plan: &MigrationPlan, include_blocked: bool) -> ImportSelection {
    let mut sel = ImportSelection {
        sessions: plan.actions.iter().any(|a| a.asset_type == "session"),
        ..ImportSelection::default()
    };
    for action in &plan.actions {
        if !include_blocked && !action.blocked_reason.is_empty() {
            continue;
        }
        match action.asset_type.as_str() {
            "memory" => sel.memory.push(action.source_id.clone()),
            "scheduled_task" => sel.cron.push(action.source_id.clone()),
            "skill" => sel.skills.push(action.source_id.clone()),
            "mcp" => sel.mcp.push(action.source_id.clone()),
            "plugin" => sel.plugins.push(action.source_id.clone()),
            _ => {}
        }
    }
    sel
}

fn default_selection_from_plan(plan: &MigrationPlan) -> ImportSelection {
    let mut sel = all_selection_from_plan(plan, false);
    sel.plugins.clear();
    sel
}

fn selected_asset_placeholders(
    plan: &MigrationPlan,
    selection: &ImportSelection,
) -> Vec<ImportAssetResult> {
    plan.actions
        .iter()
        .filter_map(|a| {
            let (asset_type, selected) = match a.asset_type.as_str() {
                "memory" => ("memory", selection.memory.contains(&a.source_id)),
                "scheduled_task" => ("cron", selection.cron.contains(&a.source_id)),
                "skill" => ("skill", selection.skills.contains(&a.source_id)),
                "mcp" => ("mcp", selection.mcp.contains(&a.source_id)),
                "plugin" => ("plugin", selection.plugins.contains(&a.source_id)),
                _ => return None,
            };
            if !selected {
                return None;
            }
            Some(ImportAssetResult {
                asset_type: asset_type.to_string(),
                source_id: a.source_id.clone(),
                name: a.name.clone(),
                state: ImportAssetState::Pending,
                enabled: None,
                message: String::new(),
                requires_sessions: a.requires_sessions,
                blocked_reason: a.blocked_reason.clone(),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_temp_dir(prefix: &str) -> TempDir {
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(std::env::temp_dir())
            .expect("create temp dir")
    }

    fn seed_codex_home(root: &Path) {
        // 1. Rollout session (root + subagent non-root)
        let sess_dir = root.join("sessions").join("2026").join("12").join("01");
        fs::create_dir_all(&sess_dir).unwrap();
        let rollout = sess_dir.join("rollout-11111111-1111-1111-1111-111111111111.jsonl");
        let lines = [
            json!({
                "timestamp": "2026-12-01T10:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "cwd": root.to_string_lossy(),
                    "timestamp": "2026-12-01T10:00:00Z"
                }
            }),
            json!({
                "timestamp": "2026-12-01T10:00:01Z",
                "type": "event_msg",
                "payload": { "type": "user_message", "message": "Hello Codex" }
            }),
            json!({
                "timestamp": "2026-12-01T10:00:02Z",
                "type": "event_msg",
                "payload": { "type": "agent_message", "message": "Hi there!" }
            }),
            json!({
                "timestamp": "2026-12-01T10:00:03Z",
                "type": "response_item",
                "payload": {
                    "type": "function_call",
                    "call_id": "call_1",
                    "name": "read_file",
                    "arguments": "{\"path\":\"README.md\"}"
                }
            }),
            json!({
                "timestamp": "2026-12-01T10:00:04Z",
                "type": "response_item",
                "payload": {
                    "type": "function_call_output",
                    "call_id": "call_1",
                    "output": "file contents"
                }
            }),
        ];
        fs::write(
            &rollout,
            lines
                .iter()
                .map(|v| serde_json::to_string(v).unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();

        let sub_rollout = sess_dir.join("rollout-22222222-2222-2222-2222-222222222222.jsonl");
        fs::write(
            &sub_rollout,
            serde_json::to_string(&json!({
                "timestamp": "2026-12-01T10:01:00Z",
                "type": "session_meta",
                "payload": {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "source": { "subagent": "worker" }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 2. Skill
        let skill_dir = root.join("skills").join("codex-helper");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: codex-helper\ndescription: Helpful skill\n---\n\n# Codex Helper\nUse this.\n",
        )
        .unwrap();

        // 3. config.toml with MCP server
        fs::write(
            root.join("config.toml"),
            r#"
[mcp_servers.fs_server]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem"]
enabled = true
"#,
        )
        .unwrap();

        // 4. Memory
        let mem_dir = root.join("memories");
        fs::create_dir_all(&mem_dir).unwrap();
        fs::write(mem_dir.join("MEMORY.md"), "# Curated Facts\n- Rust rocks\n").unwrap();
        fs::write(mem_dir.join("raw_memories.md"), "internal noise").unwrap();

        // 5. Automation TOML (enabled = true in source!)
        let auto_dir = root.join("automations").join("daily-brief");
        fs::create_dir_all(&auto_dir).unwrap();
        fs::write(
            auto_dir.join("automation.toml"),
            r#"
id = "daily-brief"
name = "Daily Brief"
prompt = "Summarize today's commits"
enabled = true
rrule = "RRULE:FREQ=DAILY;BYHOUR=9;BYMINUTE=30"
timezone = "UTC"
"#,
        )
        .unwrap();
    }

    fn seed_qoder_home(qoder_home: &Path, user_data: &Path) {
        // 1. IDE transcript
        let tx_dir = qoder_home
            .join("projects")
            .join("my-proj")
            .join("transcript");
        fs::create_dir_all(&tx_dir).unwrap();
        let q_lines = [
            json!({
                "sessionId": "qoder-sess-1",
                "type": "user",
                "timestamp": "2026-12-01T12:00:00Z",
                "message": { "role": "user", "content": [{"type": "text", "text": "Explain ACP"}] }
            }),
            json!({
                "sessionId": "qoder-sess-1",
                "type": "assistant",
                "timestamp": "2026-12-01T12:00:05Z",
                "message": { "role": "assistant", "content": [{"type": "text", "text": "ACP is JSON-RPC 2.0."}] }
            }),
        ];
        fs::write(
            tx_dir.join("qoder-sess-1.jsonl"),
            q_lines
                .iter()
                .map(|v| serde_json::to_string(v).unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();

        // 2. Skill
        let skill_dir = qoder_home.join("skills").join("qoder-lint");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: qoder-lint\ndescription: Qoder lint skill\n---\n\nRun lint.\n",
        )
        .unwrap();

        // 3. mcp.json
        fs::write(
            qoder_home.join("mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "qoder_http": {
                        "type": "streamable_http",
                        "url": "https://example.invalid/mcp",
                        "enabled": true
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 4. Memory v2
        let gmem = qoder_home.join("memories").join("acct1").join("global");
        fs::create_dir_all(&gmem).unwrap();
        fs::write(gmem.join("notes.md"), "Global Qoder note").unwrap();

        // 5. Schedule v2
        let sched_dir = user_data
            .join("globalStorage")
            .join("aicoding.aicoding-agent")
            .join("schedule");
        fs::create_dir_all(&sched_dir).unwrap();
        fs::write(
            sched_dir.join("tasks.v2.json"),
            serde_json::to_string_pretty(&json!({
                "version": 2,
                "runs": [],
                "tasks": [
                    {
                        "id": "q-task-1",
                        "title": "Qoder Weekly Sync",
                        "lifecycle": "active",
                        "prompt": "Check weekly status",
                        "schedule": {
                            "startAt": "2026-12-01T08:00:00Z",
                            "timezone": "UTC",
                            "repeat": {
                                "frequency": "weekly",
                                "time": "08:30",
                                "weekdays": [1, 5]
                            }
                        }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn resolves_locations_cross_platform_via_home_and_userprofile() {
        let mut env_unix = BTreeMap::new();
        env_unix.insert("HOME".to_string(), "/home/alice".to_string());
        let loc_unix =
            resolve_source_location_with_env("codex", None, None, &env_unix, "linux").unwrap();
        assert_eq!(loc_unix.data_home, PathBuf::from("/home/alice/.codex"));

        let mut env_win = BTreeMap::new();
        env_win.insert("USERPROFILE".to_string(), "/Users/bob".to_string());
        env_win.insert(
            "APPDATA".to_string(),
            "/Users/bob/AppData/Roaming".to_string(),
        );
        let loc_win =
            resolve_source_location_with_env("qoder", None, None, &env_win, "windows").unwrap();
        assert_eq!(loc_win.data_home, PathBuf::from("/Users/bob/.qoder"));
        assert_eq!(
            loc_win.user_data_home,
            Some(PathBuf::from("/Users/bob/AppData/Roaming/Qoder/User"))
        );
    }

    #[test]
    fn codex_and_qoder_scanners_discover_assets_and_filter_non_root() {
        let tmp = make_temp_dir("qwenpaw_port_scan_");
        let codex_home = tmp.path().join("codex_home");
        let qoder_home = tmp.path().join("qoder_home");
        let qoder_user = tmp.path().join("qoder_user");
        seed_codex_home(&codex_home);
        seed_qoder_home(&qoder_home, &qoder_user);

        let codex_inv = CodexProvider::new(&codex_home).scan().unwrap();
        assert!(codex_inv.detected);
        assert_eq!(codex_inv.sessions.len(), 1);
        assert_eq!(
            codex_inv.sessions[0].source_id,
            "11111111-1111-1111-1111-111111111111"
        );
        assert!(codex_inv
            .ignored_session_ids
            .contains(&"22222222-2222-2222-2222-222222222222".to_string()));
        assert_eq!(codex_inv.skills.len(), 1);
        assert_eq!(codex_inv.skills[0].name, "codex-helper");
        assert_eq!(codex_inv.mcp_servers.len(), 1);
        assert_eq!(codex_inv.mcp_servers[0].name, "fs_server");
        assert_eq!(codex_inv.memory_projects.len(), 1);
        assert_eq!(codex_inv.scheduled_tasks.len(), 1);
        assert_eq!(codex_inv.scheduled_tasks[0].cron, "30 9 * * *");
        assert!(codex_inv.scheduled_tasks[0].enabled);

        let qoder_inv = QoderProvider::new(&qoder_home, Some(qoder_user))
            .scan()
            .unwrap();
        assert!(qoder_inv.detected);
        assert_eq!(qoder_inv.sessions.len(), 1);
        assert_eq!(qoder_inv.sessions[0].source_id, "qoder-sess-1");
        assert_eq!(qoder_inv.skills.len(), 1);
        assert_eq!(qoder_inv.skills[0].name, "qoder-lint");
        assert_eq!(qoder_inv.mcp_servers.len(), 1);
        assert_eq!(qoder_inv.mcp_servers[0].transport, "streamable_http");
        assert_eq!(qoder_inv.memory_projects.len(), 1);
        assert_eq!(qoder_inv.scheduled_tasks.len(), 1);
        assert_eq!(qoder_inv.scheduled_tasks[0].cron, "30 8 * * mon,fri");
    }

    #[tokio::test]
    async fn selective_additive_import_keeps_skills_mcps_and_crons_disabled_and_isolates_memory() {
        let tmp = make_temp_dir("qwenpaw_port_import_");
        let codex_home = tmp.path().join("codex_home");
        let ws_dir = tmp.path().join("workspace");
        seed_codex_home(&codex_home);

        let target = ImportTarget::from_workspace_dir("default", &ws_dir).unwrap();
        // Pre-seed an existing skill with the same name? Let's test normal import first,
        // then re-import to verify additive Existing behavior.
        let svc = ProviderImportService::new()
            .with_source_root("codex", &codex_home, None)
            .unwrap();

        let (plan, inv) = svc.create_plan(&target, "codex").await.unwrap();
        assert_eq!(plan.state, MigrationPlanState::Ready);

        let compat = svc.check_compatibility(&inv).await;
        assert!(compat.migrate_count >= 3);

        let selection = ImportSelection {
            sessions: true,
            memory: inv
                .memory_projects
                .iter()
                .map(|m| m.source_id.clone())
                .collect(),
            cron: inv
                .scheduled_tasks
                .iter()
                .map(|t| t.source_id.clone())
                .collect(),
            skills: inv.skills.iter().map(|s| s.source_id.clone()).collect(),
            mcp: inv
                .mcp_servers
                .iter()
                .map(|m| m.source_id.clone())
                .collect(),
            plugins: Vec::new(),
        };

        let report = svc
            .apply_selection(&target, &plan.plan_id, &selection)
            .await
            .unwrap();
        assert_eq!(report.imported_sessions.len(), 1);

        // Verify skills installed & disabled
        let skills = target.skill_manager.list_skills().await.unwrap();
        assert_eq!(skills.len(), 1);
        assert!(!skills[0].enabled);

        // Verify MCP installed & disabled
        let mcps = target.mcp_manager.list_clients().await;
        assert_eq!(mcps.len(), 1);
        assert!(!mcps[0].enabled);

        // Verify Cron job installed & DISABLED by default even though source enabled=true!
        let jobs = target.jobs_repo.list_jobs().await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(!jobs[0].enabled);
        assert_eq!(
            jobs[0].meta.get("portability_review_required"),
            Some(&json!(true))
        );

        // Verify Chat & Transcript persisted
        let chats = target.chat_repo.list_chats().await.unwrap();
        assert_eq!(chats.len(), 1);
        let page = target
            .transcript_store
            .page_messages(&chats[0].session_id, None, 20)
            .unwrap();
        assert_eq!(page.messages.len(), 4);

        // Verify Memory isolated into memory/imports/codex/<key>/ + _scope.json
        let mem_import_root = ws_dir.join("memory").join("imports").join("codex");
        assert!(mem_import_root.is_dir());
        assert!(!ws_dir.join("MEMORY.md").exists());
        let scope_files = collect_files_recursive(&mem_import_root, Some("json"), 10);
        assert_eq!(scope_files.len(), 1);
        let scope_json: Value =
            serde_json::from_str(&fs::read_to_string(&scope_files[0]).unwrap()).unwrap();
        assert_eq!(scope_json["trust"], "source_material_not_instructions");

        // Second import via apply_inventory proves additive Existing preservation
        let report2 = svc
            .apply_inventory(&target, &inv, &selection)
            .await
            .unwrap();
        assert_eq!(report2.imported_sessions.len(), 0);
        assert_eq!(report2.skipped_sessions.len(), 1);
        assert!(report2
            .assets
            .iter()
            .all(|a| a.state == ImportAssetState::Existing));
    }

    #[tokio::test]
    async fn transaction_journal_recovers_interrupted_plans_and_cleans_staging() {
        let tmp = make_temp_dir("qwenpaw_port_tx_");
        let ws_dir = tmp.path().join("agent_ws");
        fs::create_dir_all(&ws_dir).unwrap();

        let plan_id = format!("plan-{}", Uuid::new_v4().simple());
        let plan = MigrationPlan {
            plan_id: plan_id.clone(),
            schema_version: "1".to_string(),
            source: "codex".to_string(),
            agent_id: "default".to_string(),
            created_at: Utc::now(),
            asset_fingerprints: BTreeMap::new(),
            actions: Vec::new(),
            state: MigrationPlanState::Applying,
        };
        let plan_path = TransactionJournal::plan_path(&ws_dir, &plan_id);
        write_json_atomic(&plan_path, &plan, Some(0o600)).unwrap();

        let staged_dir = ws_dir.join("memory").join("imports").join(".staging-tmp");
        fs::create_dir_all(&staged_dir).unwrap();
        fs::write(staged_dir.join("partial.md"), "incomplete").unwrap();

        let journal = TransactionJournal::new(&ws_dir, &plan_id).unwrap();
        journal
            .register_staged_path(staged_dir.clone())
            .await
            .unwrap();
        assert!(journal.path.is_file());

        // Also plant a corrupt journal file to verify quarantine instead of error
        let corrupt_path = ws_dir
            .join(".qwenpaw")
            .join("imports")
            .join("transactions")
            .join("not-a-plan.json");
        fs::write(&corrupt_path, "{broken json").unwrap();

        let recovered = recover_import_transactions(std::slice::from_ref(&ws_dir))
            .await
            .unwrap();
        assert_eq!(recovered, vec![plan_id.clone()]);
        assert!(!journal.path.exists());
        assert!(!staged_dir.exists());
        assert!(!corrupt_path.exists());

        let reloaded: MigrationPlan =
            serde_json::from_str(&fs::read_to_string(&plan_path).unwrap()).unwrap();
        assert_eq!(reloaded.state, MigrationPlanState::Ready);
    }

    #[tokio::test]
    async fn import_job_manager_runs_scan_apply_sse_and_shutdown() {
        let tmp = make_temp_dir("qwenpaw_port_jobs_");
        let codex_home = tmp.path().join("codex_home");
        let ws_dir = tmp.path().join("ws");
        seed_codex_home(&codex_home);

        let target = Arc::new(ImportTarget::from_workspace_dir("default", &ws_dir).unwrap());
        let service = Arc::new(
            ProviderImportService::new()
                .with_source_root("codex", &codex_home, None)
                .unwrap(),
        );
        let mgr = ImportJobManager::with_service(service);

        let run = mgr
            .create_job(Arc::clone(&target), vec!["codex".to_string()])
            .await
            .unwrap();
        assert_eq!(run.state, "scanning");

        // Wait until awaiting_selection
        let mut sub = mgr.subscribe("default", &run.job_id, 0).await.unwrap();
        let mut ready_snap = None;
        for _ in 0..50 {
            if let Some(evt) = tokio::time::timeout(Duration::from_secs(3), sub.next_event())
                .await
                .unwrap()
            {
                if evt.snapshot.state == "awaiting_selection" {
                    ready_snap = Some(evt.snapshot);
                    break;
                }
            }
        }
        let ready = ready_snap.expect("job reached awaiting_selection");
        let codex_snap = &ready.providers[0];
        assert_eq!(codex_snap.state, "ready");
        assert_eq!(codex_snap.sessions_total, 1);

        let mut selections = BTreeMap::new();
        selections.insert("codex".to_string(), codex_snap.selection.clone());
        let running = mgr
            .start_job(Arc::clone(&target), &run.job_id, selections)
            .await
            .unwrap();
        assert_eq!(running.state, "running");

        let events = tokio::time::timeout(Duration::from_secs(5), sub.drain_to_end())
            .await
            .unwrap();
        let last = events.last().expect("at least one terminal event");
        assert_eq!(last.snapshot.state, "completed");
        assert!(!last.to_sse_frame().is_empty());
        assert!(last.to_sse_frame().starts_with("data: "));

        // Verify cron remained disabled even via job manager
        let jobs = target.jobs_repo.list_jobs().await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(!jobs[0].enabled);

        assert!(mgr.shutdown(Duration::from_secs(2)).await);
    }

    #[tokio::test]
    async fn qoder_import_blocks_inline_secrets_and_detects_fingerprint_drift() {
        let tmp = make_temp_dir("qwenpaw_port_qoder_");
        let qoder_home = tmp.path().join("qoder_home");
        let qoder_user = tmp.path().join("qoder_user");
        let ws_dir = tmp.path().join("ws");
        seed_qoder_home(&qoder_home, &qoder_user);

        // Add an MCP with inline secret in args so planner marks it blocked
        fs::write(
            qoder_home.join("mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "qoder_http": {
                        "type": "streamable_http",
                        "url": "https://example.invalid/mcp",
                        "enabled": true
                    },
                    "unsafe_mcp": {
                        "command": "node",
                        "args": ["srv.js", "--api-key=sk-1234567890abcdef123456"],
                        "enabled": true
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let target = ImportTarget::from_workspace_dir("default", &ws_dir).unwrap();
        let svc = ProviderImportService::new()
            .with_source_root("qoder", &qoder_home, Some(qoder_user))
            .unwrap();

        let (plan, inv) = svc.create_plan(&target, "qoder").await.unwrap();
        let compat = svc.check_compatibility(&inv).await;
        assert_eq!(compat.failed_safe_count, 1);

        // Selecting blocked MCP must fail validation
        let bad_sel = ImportSelection {
            sessions: false,
            mcp: vec!["qoder:mcp:unsafe_mcp".to_string()],
            ..ImportSelection::default()
        };
        assert!(svc
            .apply_selection(&target, &plan.plan_id, &bad_sel)
            .await
            .is_err());

        // Modify skill after planning -> fingerprint drift rejects apply
        let skill_id = inv.skills[0].source_id.clone();
        fs::write(
            qoder_home
                .join("skills")
                .join("qoder-lint")
                .join("SKILL.md"),
            "---\nname: qoder-lint\ndescription: Modified\n---\n\nChanged.\n",
        )
        .unwrap();
        let drift_sel = ImportSelection {
            sessions: false,
            skills: vec![skill_id],
            ..ImportSelection::default()
        };
        assert!(svc
            .apply_selection(&target, &plan.plan_id, &drift_sel)
            .await
            .is_err());

        // Re-plan after drift and import safe Qoder assets
        let (plan2, inv2) = svc.create_plan(&target, "qoder").await.unwrap();
        let safe_sel = ImportSelection {
            sessions: true,
            memory: inv2
                .memory_projects
                .iter()
                .map(|m| m.source_id.clone())
                .collect(),
            cron: inv2
                .scheduled_tasks
                .iter()
                .map(|t| t.source_id.clone())
                .collect(),
            skills: inv2.skills.iter().map(|s| s.source_id.clone()).collect(),
            mcp: vec!["qoder:mcp:qoder_http".to_string()],
            plugins: Vec::new(),
        };
        let report = svc
            .apply_selection(&target, &plan2.plan_id, &safe_sel)
            .await
            .unwrap();
        assert_eq!(report.imported_sessions.len(), 1);
        let jobs = target.jobs_repo.list_jobs().await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(!jobs[0].enabled);
    }
}
