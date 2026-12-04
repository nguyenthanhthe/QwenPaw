//! Disjoint HTTP/WebSocket route modules for Wave B2 parallel implementation.
//!
//! Each submodule exposes:
//! - `pub fn api_routes() -> Router<Arc<AppState>>` (mounted under `/api`)
//! - `pub fn root_routes() -> Router<Arc<AppState>>` (mounted at `/`)
//! - `pub fn agent_scoped_routes() -> Router<Arc<AppState>>` (mounted under `/api/agents/{agentId}`)

#![forbid(unsafe_code)]

pub mod agents;
pub mod control;
pub mod core;
pub mod ops;
pub mod tools_ws;
