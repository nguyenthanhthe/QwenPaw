//! Provider- and engine-independent Unified Browser SDK contracts,
//! error classification, runtime config, and wire DTOs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use qwenpaw_types::QwenPawError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Computer Use protocol version mirrored from `app/computer_use/runtime.py`.
pub const COMPUTER_USE_PROTOCOL_VERSION: u32 = 2;

/// Local browser runtime configuration mirroring `BrowserConfig` in `config.py`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserRuntimeConfig {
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
    #[serde(default = "default_idle_ttl")]
    pub idle_ttl_seconds: f64,
    #[serde(default = "default_session_idle_ttl")]
    pub session_idle_ttl_seconds: f64,
    #[serde(default = "default_exec_timeout")]
    pub exec_timeout_seconds: f64,
}

fn default_true() -> bool {
    true
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_idle_ttl() -> f64 {
    600.0
}

fn default_session_idle_ttl() -> f64 {
    900.0
}

fn default_exec_timeout() -> f64 {
    120.0
}

impl Default for BrowserRuntimeConfig {
    fn default() -> Self {
        Self {
            experimental: true,
            backend: "auto".to_string(),
            identity: "auto".to_string(),
            cdp_url: None,
            cdp_port: 0,
            engine: "auto".to_string(),
            channel: None,
            executable_path: None,
            headless: "auto".to_string(),
            context: "auto".to_string(),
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

/// Stable browser transport error codes (`browser/governance/error_codes.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserErrorCode {
    Unknown,
    BridgeDisconnected,
    BridgeRequestTimeout,
    BrowserTabOccupied,
    BrowserProtocolVersionMismatch,
    BrowserCommandTooLarge,
}

impl BrowserErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::BridgeDisconnected => "bridge_disconnected",
            Self::BridgeRequestTimeout => "bridge_request_timeout",
            Self::BrowserTabOccupied => "browser_tab_occupied",
            Self::BrowserProtocolVersionMismatch => "browser_protocol_version_mismatch",
            Self::BrowserCommandTooLarge => "browser_command_too_large",
        }
    }
}

impl fmt::Display for BrowserErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of recovery categories for browser failures (`browser/errors.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCategory {
    Retryable,
    Reroute,
    AskHuman,
    Fatal,
}

impl ErrorCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retryable => "RETRYABLE",
            Self::Reroute => "REROUTE",
            Self::AskHuman => "ASK_HUMAN",
            Self::Fatal => "FATAL",
        }
    }
}

/// Internal cause dimension used for actionable browser recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCause {
    LocateFailed,
    OutOfBounds,
    CapabilityUnsupported,
    ApprovalDenied,
    ApiMisuse,
    Internal,
    StateStale,
    Timing,
}

/// Recovery policy associated with one stable transport error code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorClassification {
    pub code: BrowserErrorCode,
    pub category: ErrorCategory,
    pub suggested_action: String,
    pub cause: Option<ErrorCause>,
}

/// Classify a stable browser transport error code into its recovery category.
pub fn classify_browser_error(code: BrowserErrorCode) -> ErrorClassification {
    let (category, cause) = match code {
        BrowserErrorCode::Unknown => (ErrorCategory::Fatal, None),
        BrowserErrorCode::BridgeDisconnected => (ErrorCategory::Reroute, Some(ErrorCause::Timing)),
        BrowserErrorCode::BridgeRequestTimeout => {
            (ErrorCategory::Retryable, Some(ErrorCause::Timing))
        }
        BrowserErrorCode::BrowserTabOccupied => {
            (ErrorCategory::Retryable, Some(ErrorCause::Timing))
        }
        BrowserErrorCode::BrowserProtocolVersionMismatch => (
            ErrorCategory::Fatal,
            Some(ErrorCause::CapabilityUnsupported),
        ),
        BrowserErrorCode::BrowserCommandTooLarge => (ErrorCategory::Fatal, None),
    };
    ErrorClassification {
        code,
        category,
        suggested_action: category.as_str().to_ascii_lowercase(),
        cause,
    }
}

/// Structured browser error with explicit recovery category and optional detail.
#[derive(Debug, Clone, Error)]
pub struct BrowserError {
    pub category: ErrorCategory,
    pub suggested_action: String,
    pub reason: String,
    pub detail: String,
    pub cause: Option<ErrorCause>,
    pub code: Option<BrowserErrorCode>,
    pub example: String,
}

impl BrowserError {
    pub fn new(
        category: ErrorCategory,
        suggested_action: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            category,
            suggested_action: suggested_action.into(),
            reason: reason.into(),
            detail: String::new(),
            cause: None,
            code: None,
            example: String::new(),
        }
    }

    pub fn fatal(reason: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            category: ErrorCategory::Fatal,
            suggested_action: "fatal".to_string(),
            reason: reason.into(),
            detail: detail.into(),
            cause: None,
            code: None,
            example: String::new(),
        }
    }

    pub fn retryable(reason: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            category: ErrorCategory::Retryable,
            suggested_action: "retry".to_string(),
            reason: reason.into(),
            detail: detail.into(),
            cause: Some(ErrorCause::Timing),
            code: None,
            example: String::new(),
        }
    }

    pub fn with_code(mut self, code: BrowserErrorCode) -> Self {
        self.code = Some(code);
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    pub fn with_cause(mut self, cause: ErrorCause) -> Self {
        self.cause = Some(cause);
        self
    }
}

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::new();
        let sa = self.suggested_action.trim();
        if !sa.is_empty() {
            parts.push(sa);
        }
        let r = self.reason.trim();
        if !r.is_empty() {
            parts.push(r);
        }
        let joined = parts.join(" — ");
        if !self.example.trim().is_empty() {
            if joined.is_empty() {
                write!(f, "Example:\n{}", self.example.trim())
            } else {
                write!(f, "{joined} — Example:\n{}", self.example.trim())
            }
        } else {
            f.write_str(&joined)
        }
    }
}

impl From<BrowserError> for QwenPawError {
    fn from(err: BrowserError) -> Self {
        if err.detail.is_empty() {
            QwenPawError::ExternalService(err.to_string())
        } else {
            QwenPawError::ExternalService(format!("{} ({})", err, err.detail))
        }
    }
}

/// Completeness of one browser observation (`Coverage` in `contracts.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Coverage {
    Complete,
    Partial,
    Stale,
    Unavailable,
}

/// Internal-only action receipt levels (`ActionLevel` in `contracts.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionLevel {
    Dispatched,
    Received,
}

/// Which browser mechanism is being controlled (`Variant` in `contracts.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Variant {
    Playwright,
    Chrome,
    Cdp,
}

/// Whether a browser identity is persistent, independent of variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    Auto,
    Incognito,
    Profile,
}

impl Context {
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "incognito" => Self::Incognito,
            "profile" => Self::Profile,
            _ => Self::Auto,
        }
    }
}

/// Opaque version stamp for one session-context observation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContextVersion {
    pub token: String,
}

impl ContextVersion {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

/// One replayable operation in a lazy locator chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocatorStep {
    pub method: String,
    #[serde(default)]
    pub args: Vec<Value>,
    #[serde(default)]
    pub kwargs: BTreeMap<String, Value>,
}

/// Execution identity: workspace profile plus session-context key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BrowserOwner {
    pub workspace_id: String,
    pub session_id: String,
}

impl BrowserOwner {
    pub fn new(workspace_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            session_id: session_id.into(),
        }
    }

    /// Return whether this owner can cross the broker boundary.
    pub fn is_valid(&self) -> bool {
        !self.workspace_id.is_empty() && !self.session_id.is_empty()
    }

    /// Compose the per-session worker isolation key (`"{workspace_id}/{session_id}"`).
    pub fn worker_key(&self) -> String {
        format!("{}/{}", self.workspace_id, self.session_id)
    }
}

/// A safe reference to one page in a session-context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRef {
    pub id: String,
    pub url: String,
    pub title: String,
    pub active: bool,
}

/// The current browser page summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentSurface {
    pub url: String,
    pub title: String,
    pub page_id: String,
    pub load_state: String,
}

/// A safe, provider-neutral element summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedElement {
    pub role: String,
    pub name: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub ref_id: Option<String>,
}

/// Stage where a coverage gap occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverageGapStage {
    Capture,
    Selection,
    Delivery,
}

/// An explicit reason why an observation cannot be complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub stage: CoverageGapStage,
    pub source: String,
    pub reason: String,
    pub examined: usize,
    pub omitted: usize,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub frame: Option<String>,
    #[serde(default)]
    pub requested: Option<usize>,
    #[serde(default)]
    pub effective: Option<usize>,
}

/// A structural page observation with explicit evidence boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub elements: Vec<ObservedElement>,
    pub coverage: Coverage,
    #[serde(default)]
    pub gaps: Vec<CoverageGap>,
    pub context_version: ContextVersion,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub match_count: Option<usize>,
    #[serde(default)]
    pub coverage_note: String,
}

/// One readable segment returned from a browser surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSegment {
    pub kind: String,
    pub text: String,
}

/// Read output and its coverage evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadResult {
    pub segments: Vec<ReadSegment>,
    pub coverage: Coverage,
    #[serde(default)]
    pub gaps: Vec<CoverageGap>,
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Summary of a browser region exposed to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionSummary {
    pub kind: String,
    pub boundary: String,
    pub accessible: bool,
}

/// A pending browser dialog exposed as raw mechanism information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogInfo {
    pub kind: String,
    pub message: String,
}

/// A pending file chooser exposed as raw mechanism information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChooserInfo {
    pub multiple: bool,
}

/// Evidence level and pending side effects of one browser action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    pub level: ActionLevel,
    pub evidence: String,
    #[serde(default)]
    pub pending_dialog: Option<DialogInfo>,
    #[serde(default)]
    pub pending_file_chooser: Option<FileChooserInfo>,
}

/// A declared capability answer without executing browser behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityVerdict {
    pub value: String,
    pub reason: String,
}

/// Connection state for one browser session-context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub owner: BrowserOwner,
    pub variant: Variant,
    pub context: Context,
    pub identity: String,
    pub connected: bool,
}

/// Opaque handle to a provider resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceHandle {
    pub id: String,
}

/// A normalized network response summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResponse {
    pub status: u16,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

/// A declarative condition consumed by the semantic runtime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub kind: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
}

/// Structured browser action request accepted by `BrowserService::execute`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserActionRequest {
    pub action: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default)]
    pub page_id: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Structured browser action response returned by `BrowserService::execute`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserActionResponse {
    pub ok: bool,
    pub action: String,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub result: Option<ActionResult>,
    #[serde(default)]
    pub surface: Option<CurrentSurface>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Wire execution request mirroring `browser/execution/wire.py::ExecRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub request_id: String,
    pub code: String,
    #[serde(default = "default_auto")]
    pub context: String,
    #[serde(default = "default_owner_part")]
    pub owner_workspace_id: String,
    #[serde(default = "default_owner_part")]
    pub owner_session_id: String,
}

fn default_owner_part() -> String {
    "default".to_string()
}

/// Wire execution result mirroring `browser/execution/wire.py::ExecResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecResult {
    pub request_id: String,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub error: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub handoff: Option<BTreeMap<String, Value>>,
}

/// Approval request crossing the execution boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub origin: String,
    pub action_category: String,
    #[serde(default)]
    pub signal: BTreeMap<String, Value>,
}

/// Approval decision token returned across the execution boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenVerdict {
    pub request_id: String,
    pub decision: String,
    #[serde(default)]
    pub token: Option<String>,
}

/// Out-of-band interrupt event raised during browser execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventInterrupt {
    pub request_id: String,
    pub kind: String,
    #[serde(default)]
    pub payload: BTreeMap<String, Value>,
}

/// Computer Use runtime preconditions (`app/computer_use/runtime.py::RuntimeStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub supported_platform: bool,
    pub host_reachable: bool,
}

impl RuntimeStatus {
    /// Whether a desktop capability can actually be obtained here.
    pub fn available(self) -> bool {
        self.supported_platform && self.host_reachable
    }
}

/// Opaque desktop-host capability (`app/computer_use/runtime.py::RuntimeCapability`).
#[derive(Debug, Clone)]
pub struct RuntimeCapability {
    pipe_name: String,
    secret: String,
    pub protocol_version: u32,
}

impl RuntimeCapability {
    pub fn new(
        pipe_name: impl Into<String>,
        secret: impl Into<String>,
        protocol_version: u32,
    ) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            secret: secret.into(),
            protocol_version,
        }
    }

    /// Compare endpoint identity without comparing secrets.
    pub fn names_same_endpoint(&self, other: &Self) -> bool {
        self.pipe_name == other.pipe_name
    }

    pub fn is_valid(&self) -> bool {
        !self.pipe_name.is_empty()
            && !self.secret.is_empty()
            && self.protocol_version == COMPUTER_USE_PROTOCOL_VERSION
    }
}
