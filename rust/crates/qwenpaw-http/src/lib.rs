//! Pure-Rust HTTP/WebSocket/SSE server foundation for QwenPaw.
//!
//! Provides:
//! - [`CompactJson`]: FastAPI-parity compact UTF-8 JSON responses
//! - [`JsonBody`], [`ValidatedJson`], [`validate_required_fields`], [`PathParamMap`]:
//!   Pydantic v2 HTTP 422 extractors without `"url"`
//! - [`ApiError`], [`ApiResult`], [`ValidationErrorItem`]: exact upstream HTTP error envelopes
//! - [`AppState`], [`resolve_agent_id`], [`resolve_agent_workspace`]: complete shared server state
//! - 6-layer Tower/Axum middleware stack (`Cors`, `RuntimeBoundary`, `TrustedProxyScheme`,
//!   `Auth`, `AgentContext`, `ResponseCompression >= 1000B`)
//! - Static Console SPA serving & fallback (`src/static_spa.rs`)
//! - Disjoint 5-module route tree (`routes::{core, agents, tools_ws, ops, control}`)
//! - [`build_router`] & [`build_app`]

#![forbid(unsafe_code)]

pub mod error;
pub mod extract;
pub mod json;
pub mod middleware;
pub mod router;
pub mod routes;
pub mod state;
pub mod static_spa;

pub use error::{ApiError, ApiErrorDetail, ApiResult, ValidationErrorItem};
pub use extract::{
    parse_json_body, validate_required_fields, JsonBody, PathParamMap, RequiredFields,
    ValidatedJson,
};
pub use json::{compact_json_response, compact_raw_json_response, sse_from_mpsc, CompactJson};
pub use middleware::{
    apply_middleware_stack, build_cors_layer, extract_direct_peer, request_accepts_gzip,
    AuthenticatedUser, ClientIp, ForwardedScheme, RequestAgentContext, ResponseCompressionLayer,
    DEFAULT_COMPRESSION_MIN_BYTES,
};
pub use router::{build_app, build_router, fallback_not_found};
pub use state::{
    resolve_agent_id, resolve_agent_workspace, resolve_agent_workspace_explicit, AppState,
    AvatarHistoryEntry, AvatarProfile, AvatarStore, BackupJobState, CommunityConnectionState,
    ConsoleBackgroundTask, LoginRateLimiter, OAuthSessionRecord, RelayRuns, RuntimeClientEntry,
};
pub use static_spa::{
    read_root, resolve_console_static_dir, safe_resolve_static_file, serve_index_html,
    serve_static_file, spa_fallback, spa_routes, ConsoleUnavailableMessage, CONSOLE_STATIC_DIR_ENV,
};
