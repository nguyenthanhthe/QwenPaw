//! Structured HTTP error envelopes matching upstream QwenPaw FastAPI responses.

#![forbid(unsafe_code)]

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use qwenpaw_types::QwenPawError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::json::compact_json_response;

/// Result alias used by QwenPaw HTTP route handlers.
pub type ApiResult<T> = std::result::Result<T, ApiError>;

/// Single Pydantic v2 validation error entry (`{"type", "loc", "msg", "input"}`, NO `"url"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationErrorItem {
    #[serde(rename = "type")]
    pub error_type: String,
    pub loc: Vec<Value>,
    pub msg: String,
    pub input: Value,
}

impl ValidationErrorItem {
    /// Construct a Pydantic v2 `"missing"` (`"Field required"`) entry at `["body", field]`.
    pub fn missing_body_field(field: &str, input: Value) -> Self {
        Self {
            error_type: "missing".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String(field.to_string()),
            ],
            msg: "Field required".to_string(),
            input,
        }
    }
}

/// Preserves exact field order for structured `"detail"` payloads (`ValidationErrorItem`
/// and `ConflictCode`) without passing through `serde_json::Value`'s `BTreeMap` sorting.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ApiErrorDetail {
    Message(String),
    Validation(Vec<ValidationErrorItem>),
    ConflictCode { code: String, message: String },
    Json(Value),
}

#[derive(Serialize)]
struct DetailEnvelope<'a> {
    detail: &'a ApiErrorDetail,
}

/// HTTP error response serializing as `{"detail": ...}` with compact JSON.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub detail: ApiErrorDetail,
}

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<Value>) -> Self {
        Self {
            status,
            detail: ApiErrorDetail::Json(detail.into()),
        }
    }

    pub fn with_message(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            detail: ApiErrorDetail::Message(message.into()),
        }
    }

    /// `404 {"detail":"Not Found"}`
    pub fn not_found() -> Self {
        Self::with_message(StatusCode::NOT_FOUND, "Not Found")
    }

    /// `404 {"detail":"<message>"}`
    pub fn not_found_detail(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::NOT_FOUND, message)
    }

    /// `404 {"detail":"Chat not found: <chat_id>"}`
    pub fn chat_not_found(chat_id: &str) -> Self {
        Self::with_message(StatusCode::NOT_FOUND, format!("Chat not found: {chat_id}"))
    }

    /// `404 {"detail":"Agent '<agent_id>' not found in config"}`
    pub fn agent_not_found_in_config(agent_id: &str) -> Self {
        Self::with_message(
            StatusCode::NOT_FOUND,
            format!("Agent '{agent_id}' not found in config"),
        )
    }

    /// `404 {"detail":"Agent '<agent_id>' not found"}`
    pub fn agent_not_found(agent_id: &str) -> Self {
        Self::with_message(
            StatusCode::NOT_FOUND,
            format!("Agent '{agent_id}' not found"),
        )
    }

    /// `403 {"detail":"Agent '<agent_id>' is disabled"}`
    pub fn agent_disabled(agent_id: &str) -> Self {
        Self::with_message(
            StatusCode::FORBIDDEN,
            format!("Agent '{agent_id}' is disabled"),
        )
    }

    /// `503 {"detail":"Console is not installed"}`
    pub fn console_not_installed() -> Self {
        Self::with_message(StatusCode::SERVICE_UNAVAILABLE, "Console is not installed")
    }

    /// `503 {"detail":"<message>"}`
    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    /// `400 {"detail":"<message>"}`
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::BAD_REQUEST, message)
    }

    /// `401 {"detail":"<message>"}`
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::UNAUTHORIZED, message)
    }

    /// `403 {"detail":"<message>"}`
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::FORBIDDEN, message)
    }

    /// `409 {"detail":"<message>"}`
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::CONFLICT, message)
    }

    /// `409 {"detail":{"code":"...","message":"..."}}`
    pub fn conflict_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            detail: ApiErrorDetail::ConflictCode {
                code: code.into(),
                message: message.into(),
            },
        }
    }

    /// `422 {"detail":[...]}` matching Pydantic v2 validation errors.
    pub fn validation(items: Vec<ValidationErrorItem>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            detail: ApiErrorDetail::Validation(items),
        }
    }

    /// `423 {"detail":"<message>"}`
    pub fn locked(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::LOCKED, message)
    }

    /// `429 {"detail":"<message>"}`
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::TOO_MANY_REQUESTS, message)
    }

    /// `500 {"detail":"<message>"}`
    pub fn internal(message: impl Into<String>) -> Self {
        Self::with_message(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            ApiErrorDetail::Message(m) => write!(f, "HTTP {}: {m}", self.status.as_u16()),
            ApiErrorDetail::Validation(items) => {
                write!(
                    f,
                    "HTTP {}: {} validation error(s)",
                    self.status.as_u16(),
                    items.len()
                )
            }
            ApiErrorDetail::ConflictCode { code, message } => {
                write!(f, "HTTP {}: [{code}] {message}", self.status.as_u16())
            }
            ApiErrorDetail::Json(v) => write!(f, "HTTP {}: {v}", self.status.as_u16()),
        }
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let envelope = DetailEnvelope {
            detail: &self.detail,
        };
        compact_json_response(self.status, &envelope)
    }
}

impl From<QwenPawError> for ApiError {
    fn from(err: QwenPawError) -> Self {
        match &err {
            QwenPawError::AgentConfigConflict(_) => {
                Self::conflict_code(err.error_code(), err.to_string())
            }
            QwenPawError::AgentState(msg) if msg.contains("is disabled") => {
                Self::with_message(StatusCode::FORBIDDEN, msg.clone())
            }
            QwenPawError::UnknownAgent(msg)
            | QwenPawError::NotFound(msg)
            | QwenPawError::ModelNotFound(msg) => {
                Self::with_message(StatusCode::NOT_FOUND, msg.clone())
            }
            QwenPawError::Auth(msg) | QwenPawError::UnauthorizedModelAccess(msg) => {
                Self::with_message(StatusCode::UNAUTHORIZED, msg.clone())
            }
            QwenPawError::SandboxViolation(msg) => {
                Self::with_message(StatusCode::FORBIDDEN, msg.clone())
            }
            QwenPawError::BackupConflict(msg) | QwenPawError::SkillConflict(msg) => {
                Self::with_message(StatusCode::CONFLICT, msg.clone())
            }
            QwenPawError::RateLimitExceeded(msg) | QwenPawError::ModelQuotaExceeded(msg) => {
                Self::with_message(StatusCode::TOO_MANY_REQUESTS, msg.clone())
            }
            QwenPawError::ModelTimeout(msg) => {
                Self::with_message(StatusCode::GATEWAY_TIMEOUT, msg.clone())
            }
            _ => {
                let status = StatusCode::from_u16(err.http_status())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                Self::with_message(status, err.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn read_body(resp: Response) -> (StatusCode, String) {
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn api_error_matches_exact_envelopes() {
        let (st, body) = read_body(ApiError::not_found().into_response()).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, r#"{"detail":"Not Found"}"#);

        let (st, body) =
            read_body(ApiError::chat_not_found("nonexistent-chat-999").into_response()).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(body, r#"{"detail":"Chat not found: nonexistent-chat-999"}"#);

        let (st, body) =
            read_body(ApiError::agent_not_found_in_config("nonexistent-agent-999").into_response())
                .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(
            body,
            r#"{"detail":"Agent 'nonexistent-agent-999' not found in config"}"#
        );

        let (st, body) = read_body(ApiError::console_not_installed().into_response()).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, r#"{"detail":"Console is not installed"}"#);

        let (st, body) = read_body(
            ApiError::from(QwenPawError::AgentConfigConflict("default".into())).into_response(),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(
            body,
            r#"{"detail":{"code":"AGENT_CONFIG_STALE","message":"Agent 'default' changed on disk; reload it and retry"}}"#
        );
    }
}
