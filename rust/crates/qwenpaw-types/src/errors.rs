//! Application error definitions, stable error codes, and HTTP status mappings.
//!
//! Mirrors `src/qwenpaw/exceptions.py` and `src/qwenpaw/app/exception_handlers.py`.

#![forbid(unsafe_code)]

use crate::identifiers::{ArtifactValidationError, DescriptorValidationError};
use serde::{Deserialize, Serialize};

/// Canonical result alias for QwenPaw crates.
pub type Result<T> = std::result::Result<T, QwenPawError>;

/// Structured error body matching FastAPI `{"detail": {"code": ..., "message": ...}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

/// Top-level error envelope serialized for structured HTTP errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub detail: ErrorDetail,
}

/// Unified error enum spanning QwenPaw configuration, model runtime, channel,
/// security, skill, backup, storage, and serialization errors.
#[derive(Debug, thiserror::Error)]
pub enum QwenPawError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Agent '{0}' changed on disk; reload it and retry")]
    AgentConfigConflict(String),

    #[error("{0}")]
    ModelExecution(String),

    #[error("{0}")]
    ModelTimeout(String),

    #[error("{0}")]
    UnauthorizedModelAccess(String),

    #[error("{0}")]
    ModelQuotaExceeded(String),

    #[error("{0}")]
    ModelContextLengthExceeded(String),

    #[error("{0}")]
    UnknownAgent(String),

    #[error("{0}")]
    ExternalService(String),

    #[error("{0}")]
    ModelNotFound(String),

    #[error("{0}")]
    RateLimitExceeded(String),

    #[error("{0}")]
    Provider(String),

    #[error("{0}")]
    ModelFormatter(String),

    #[error("{0}")]
    SystemCommand(String),

    #[error("{0}")]
    Channel(String),

    #[error("{0}")]
    AgentState(String),

    #[error("{0}")]
    Skills(String),

    #[error("{0}")]
    HookCycle(String),

    #[error("{0}")]
    SkillConflict(String),

    #[error("{0}")]
    SkillScan(String),

    #[error("{0}")]
    CommandExecution(String),

    #[error("{0}")]
    ProcessLaunch(String),

    #[error("{0}")]
    SandboxViolation(String),

    #[error("{0}")]
    BackupConflict(String),

    #[error("{0}")]
    BackupValidation(String),

    #[error("{0}")]
    PrdValidation(String),

    #[error("{0}")]
    DirectUrlDownloadRejected(String),

    #[error("{0}")]
    Lsp(String),

    #[error("{0}")]
    Acp(String),

    #[error("{0}")]
    Auth(String),

    #[error("{0}")]
    Validation(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl QwenPawError {
    /// Return the stable upstream QwenPaw error code string.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Config(_) => "CONFIG_ERROR",
            Self::AgentConfigConflict(_) => "AGENT_CONFIG_STALE",
            Self::ModelExecution(_) => "MODEL_EXECUTION_ERROR",
            Self::ModelTimeout(_) => "MODEL_TIMEOUT",
            Self::UnauthorizedModelAccess(_) => "UNAUTHORIZED_MODEL_ACCESS",
            Self::ModelQuotaExceeded(_) => "MODEL_QUOTA_EXCEEDED",
            Self::ModelContextLengthExceeded(_) => "MODEL_CONTEXT_LENGTH_EXCEEDED",
            Self::UnknownAgent(_) => "UNKNOWN_AGENT_ERROR",
            Self::ExternalService(_) => "EXTERNAL_SERVICE_ERROR",
            Self::ModelNotFound(_) => "MODEL_NOT_FOUND",
            Self::RateLimitExceeded(_) => "RATE_LIMIT_EXCEEDED",
            Self::Provider(_) => "PROVIDER_ERROR",
            Self::ModelFormatter(_) => "MODEL_FORMATTER_ERROR",
            Self::SystemCommand(_) => "SYSTEM_COMMAND_ERROR",
            Self::Channel(_) => "EXTERNAL_SERVICE_ERROR",
            Self::AgentState(_) => "AGENT_STATE_ERROR",
            Self::Skills(_) => "SKILLS_ERROR",
            Self::HookCycle(_) => "HOOK_CYCLE_ERROR",
            Self::SkillConflict(_) => "SKILLS_ERROR",
            Self::SkillScan(_) => "SKILLS_ERROR",
            Self::CommandExecution(_) => "COMMAND_EXECUTION_ERROR",
            Self::ProcessLaunch(_) => "PROCESS_LAUNCH_ERROR",
            Self::SandboxViolation(_) => "SANDBOX_VIOLATION",
            Self::BackupConflict(_) => "BACKUP_CONFLICT",
            Self::BackupValidation(_) => "BACKUP_VALIDATION_ERROR",
            Self::PrdValidation(_) => "PRD_VALIDATION_ERROR",
            Self::DirectUrlDownloadRejected(_) => "DIRECT_URL_DOWNLOAD_REJECTED",
            Self::Lsp(_) => "LSP_ERROR",
            Self::Acp(_) => "EXTERNAL_SERVICE_ERROR",
            Self::Auth(_) => "AUTH_ERROR",
            Self::Validation(_) => "VALIDATION_ERROR",
            Self::NotFound(_) => "NOT_FOUND",
            Self::Storage(_) => "STORAGE_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    /// Return the canonical HTTP status code for this error.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Config(_)
            | Self::ModelContextLengthExceeded(_)
            | Self::ModelFormatter(_)
            | Self::Skills(_)
            | Self::HookCycle(_)
            | Self::SkillScan(_)
            | Self::BackupValidation(_)
            | Self::PrdValidation(_)
            | Self::DirectUrlDownloadRejected(_)
            | Self::Validation(_)
            | Self::Json(_) => 400,
            Self::UnauthorizedModelAccess(_) | Self::Auth(_) => 401,
            Self::SandboxViolation(_) => 403,
            Self::UnknownAgent(_) | Self::ModelNotFound(_) | Self::NotFound(_) => 404,
            Self::AgentConfigConflict(_) | Self::SkillConflict(_) | Self::BackupConflict(_) => 409,
            Self::ModelQuotaExceeded(_) | Self::RateLimitExceeded(_) => 429,
            Self::ModelExecution(_)
            | Self::ExternalService(_)
            | Self::Provider(_)
            | Self::Channel(_)
            | Self::Acp(_) => 502,
            Self::ModelTimeout(_) => 504,
            Self::SystemCommand(_)
            | Self::AgentState(_)
            | Self::CommandExecution(_)
            | Self::ProcessLaunch(_)
            | Self::Lsp(_)
            | Self::Storage(_)
            | Self::Io(_) => 500,
        }
    }

    /// Build a structured HTTP error envelope (`{"detail": {"code", "message"}}`).
    pub fn to_error_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            detail: ErrorDetail {
                code: self.error_code().to_string(),
                message: self.to_string(),
            },
        }
    }
}

impl From<DescriptorValidationError> for QwenPawError {
    fn from(err: DescriptorValidationError) -> Self {
        Self::Validation(err.message)
    }
}

impl From<ArtifactValidationError> for QwenPawError {
    fn from(err: ArtifactValidationError) -> Self {
        Self::Validation(err.message)
    }
}

const ERROR_SUMMARY_MAX_LEN: usize = 200;

fn truncate_summary(raw: &str) -> String {
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(ERROR_SUMMARY_MAX_LEN).collect();
        }
    }
    raw.trim().chars().take(ERROR_SUMMARY_MAX_LEN).collect()
}

fn append_reason(base: String, raw_message: &str) -> String {
    let summary = truncate_summary(raw_message);
    if summary.is_empty() {
        base
    } else {
        format!("{base}. Reason: {summary}")
    }
}

fn is_model_related_error(status_code: Option<u16>, error_type: &str, message_lower: &str) -> bool {
    let type_lower = error_type.to_lowercase();
    const MODEL_EXCEPTION_TYPES: &[&str] = &[
        "api",
        "model",
        "openai",
        "anthropic",
        "completion",
        "chat",
        "generation",
        "inference",
        "llm",
    ];
    if MODEL_EXCEPTION_TYPES
        .iter()
        .any(|kw| type_lower.contains(kw))
    {
        return true;
    }
    if status_code.is_some() {
        return true;
    }
    const MODEL_KEYWORDS: &[&str] = &[
        "api",
        "model",
        "token",
        "completion",
        "chat",
        "openai",
        "anthropic",
        "rate limit",
        "quota",
        "context length",
        "context_length",
        "authentication",
        "unauthorized",
        "forbidden",
        "timeout",
        "timed out",
    ];
    MODEL_KEYWORDS.iter().any(|kw| message_lower.contains(kw))
}

/// Classify a provider/SDK error into the matching `QwenPawError` variant.
///
/// Mirrors `convert_model_exception` in `src/qwenpaw/exceptions.py`.
pub fn convert_model_exception(
    status_code: Option<u16>,
    error_type: &str,
    raw_message: &str,
    model_name: Option<&str>,
) -> QwenPawError {
    let message_lower = raw_message.to_lowercase();
    if !is_model_related_error(status_code, error_type, &message_lower) {
        let msg = if raw_message.is_empty() {
            "Unknown agent error".to_string()
        } else {
            raw_message.to_string()
        };
        return QwenPawError::UnknownAgent(msg);
    }

    let model = model_name.filter(|m| !m.is_empty()).unwrap_or("unknown");

    if error_type == "ValidationError" {
        return QwenPawError::ModelExecution(append_reason(
            format!("Model '{model}' execution failed"),
            raw_message,
        ));
    }

    if matches!(status_code, Some(401 | 403)) {
        return QwenPawError::UnauthorizedModelAccess(append_reason(
            format!("Unauthorized access to model '{model}'"),
            raw_message,
        ));
    }
    if status_code == Some(429) {
        return QwenPawError::ModelQuotaExceeded(append_reason(
            format!("Quota exceeded for model '{model}'"),
            raw_message,
        ));
    }

    const AUTH_KEYWORDS: &[&str] = &[
        "unauthorized",
        "authentication",
        "api key",
        "invalid key",
        "forbidden",
    ];
    if AUTH_KEYWORDS.iter().any(|kw| message_lower.contains(kw)) {
        return QwenPawError::UnauthorizedModelAccess(append_reason(
            format!("Unauthorized access to model '{model}'"),
            raw_message,
        ));
    }

    const QUOTA_KEYWORDS: &[&str] = &["rate limit", "quota", "too many requests"];
    if QUOTA_KEYWORDS.iter().any(|kw| message_lower.contains(kw)) {
        return QwenPawError::ModelQuotaExceeded(append_reason(
            format!("Quota exceeded for model '{model}'"),
            raw_message,
        ));
    }

    const TIMEOUT_KEYWORDS: &[&str] = &["timeout", "timed out", "deadline exceeded"];
    if TIMEOUT_KEYWORDS.iter().any(|kw| message_lower.contains(kw)) {
        return QwenPawError::ModelTimeout(append_reason(
            format!("Model '{model}' timed out"),
            raw_message,
        ));
    }

    const CONTEXT_KEYWORDS: &[&str] = &[
        "context length",
        "context_length",
        "context limit",
        "maximum context",
        "context window",
        "too many tokens",
    ];
    if CONTEXT_KEYWORDS.iter().any(|kw| message_lower.contains(kw)) {
        return QwenPawError::ModelContextLengthExceeded(append_reason(
            format!("Context length exceeded for model '{model}'"),
            raw_message,
        ));
    }

    QwenPawError::ModelExecution(append_reason(
        format!("Model '{model}' execution failed"),
        raw_message,
    ))
}
