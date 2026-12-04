//! Providers/models, OAuth/ChatGPT, skills/market, tools, tool-calls, MCP,
//! workspace/files/git/project-directory/checkpoints HTTP routes.

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::Router;

use crate::state::AppState;

pub mod mcp;
pub mod models;
pub mod skills;
pub mod tools;
pub mod workspace;

pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(models::api_routes())
        .merge(skills::agent_and_api_routes())
        .merge(skills::api_only_routes())
        .merge(tools::agent_and_api_routes())
        .merge(tools::api_only_routes())
        .merge(mcp::agent_and_api_routes())
        .merge(workspace::agent_and_api_routes())
        .merge(workspace::api_only_routes())
}

pub fn root_routes() -> Router<Arc<AppState>> {
    Router::new()
}

pub fn agent_scoped_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(skills::agent_and_api_routes())
        .merge(tools::agent_and_api_routes())
        .merge(mcp::agent_and_api_routes())
        .merge(workspace::agent_and_api_routes())
}
