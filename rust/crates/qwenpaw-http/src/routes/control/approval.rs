//! Approval control-plane routes (`/api/approval/{list,approve,deny}`).
//!
//! Mirrors `src/qwenpaw/app/routers/approval.py` backed by [`AppState::approval_service`].

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Extension, Router};
use qwenpaw_security::{
    approval_display_fields, ApprovalActor, ApprovalDecision, ApprovalScope, PendingApproval,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ApiError, ApiResult};
use crate::extract::{RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::{AuthenticatedUser, RequestAgentContext};
use crate::state::AppState;

/// Sub-router mounted under `/api` for `/api/approval/*`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/approval/approve", post(post_approval_approve))
        .route("/approval/deny", post(post_approval_deny))
        .route("/approval/list", get(get_approval_list))
}

#[derive(Debug, Deserialize)]
struct ApprovalActionRequest {
    request_id: String,
    session_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    user_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

impl RequiredFields for ApprovalActionRequest {
    fn required_fields() -> &'static [&'static str] {
        &["request_id", "session_id"]
    }
}

#[derive(Debug, Serialize)]
struct ApprovalActionResponse {
    success: bool,
    message: String,
    tool_name: Option<String>,
    request_id: String,
}

#[derive(Debug, Deserialize, Default)]
struct ApprovalListQuery {
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct PendingApprovalItem {
    request_id: String,
    session_id: String,
    root_session_id: String,
    owner_agent_id: String,
    agent_id: String,
    tool_name: String,
    tool_display_name: String,
    tool_source: String,
    exact_target: String,
    similar_target: String,
    is_generalized: bool,
    approval_behavior: String,
    severity: String,
    findings_count: usize,
    created_at: f64,
    timeout_seconds: f64,
    result_summary: String,
    reasoning: String,
}

#[derive(Debug, Serialize)]
struct ApprovalListResponse {
    pending_approvals: Vec<PendingApprovalItem>,
    count: usize,
}

fn short_request_id(request_id: &str) -> String {
    request_id.chars().take(16).collect()
}

fn console_admin_actor(
    auth_user: Option<&AuthenticatedUser>,
    pending: &PendingApproval,
) -> ApprovalActor {
    let username = auth_user
        .map(|u| u.0.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("console")
        .to_string();
    ApprovalActor {
        session_id: pending.session_id.clone(),
        root_session_id: pending.root_session_id.clone(),
        user_id: username,
        channel: "console".to_string(),
        agent_id: pending.agent_id.clone(),
        is_admin: true,
    }
}

fn parse_approval_scope(raw: Option<&str>) -> Option<ApprovalScope> {
    let trimmed = raw?.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "exact" => Some(ApprovalScope::Exact),
        "similar" => Some(ApprovalScope::Similar),
        _ => None,
    }
}

fn to_pending_item(pending: &PendingApproval) -> PendingApprovalItem {
    let disp = approval_display_fields(pending);
    let reasoning = pending
        .extra
        .get("reasoning")
        .map(|val| match val {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        })
        .unwrap_or_default();

    PendingApprovalItem {
        request_id: pending.request_id.clone(),
        session_id: pending.session_id.clone(),
        root_session_id: pending.root_session_id.clone(),
        owner_agent_id: pending.owner_agent_id.clone(),
        agent_id: pending.agent_id.clone(),
        tool_name: pending.tool_name.clone(),
        tool_display_name: disp.tool_display_name,
        tool_source: disp.tool_source,
        exact_target: disp.exact_target,
        similar_target: disp.similar_target,
        is_generalized: disp.is_generalized,
        approval_behavior: disp.approval_behavior,
        severity: pending.severity.clone(),
        findings_count: pending.findings_count,
        created_at: pending.created_at,
        timeout_seconds: pending.timeout_seconds,
        result_summary: pending.result_summary.clone(),
        reasoning,
    }
}

async fn post_approval_approve(
    State(state): State<Arc<AppState>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    ValidatedJson(body): ValidatedJson<ApprovalActionRequest>,
) -> ApiResult<CompactJson<ApprovalActionResponse>> {
    let pending = state
        .approval_service
        .get_request(&body.request_id)
        .ok_or_else(|| {
            ApiError::not_found_detail(format!(
                "Approval request not found: {}",
                short_request_id(&body.request_id)
            ))
        })?;

    if pending.root_session_id != body.session_id {
        return Err(ApiError::forbidden(
            "Root session mismatch: cannot approve other session trees",
        ));
    }

    let scope = parse_approval_scope(body.scope.as_deref());
    let actor = console_admin_actor(auth_user.as_ref().map(|e| &e.0), &pending);
    let resolved = state
        .approval_service
        .resolve_request(
            &body.request_id,
            ApprovalDecision::Approved,
            scope,
            Some(&actor),
        )
        .map_err(|e| ApiError::forbidden(e.to_string()))?
        .ok_or_else(|| ApiError::conflict("Approval request already resolved or expired"))?;

    Ok(CompactJson(ApprovalActionResponse {
        success: true,
        message: format!("Tool '{}' approved, executing...", resolved.tool_name),
        tool_name: Some(resolved.tool_name),
        request_id: body.request_id,
    }))
}

async fn post_approval_deny(
    State(state): State<Arc<AppState>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    ValidatedJson(body): ValidatedJson<ApprovalActionRequest>,
) -> ApiResult<CompactJson<ApprovalActionResponse>> {
    let reason = body
        .reason
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("User denied")
        .to_string();

    let pending = state
        .approval_service
        .get_request(&body.request_id)
        .ok_or_else(|| {
            ApiError::not_found_detail(format!(
                "Approval request not found: {}",
                short_request_id(&body.request_id)
            ))
        })?;

    if pending.root_session_id != body.session_id {
        return Err(ApiError::forbidden(
            "Root session mismatch: cannot approve other session trees",
        ));
    }

    let actor = console_admin_actor(auth_user.as_ref().map(|e| &e.0), &pending);
    let resolved = state
        .approval_service
        .resolve_request(
            &body.request_id,
            ApprovalDecision::Denied,
            None,
            Some(&actor),
        )
        .map_err(|e| ApiError::forbidden(e.to_string()))?
        .ok_or_else(|| ApiError::conflict("Approval request already resolved or expired"))?;

    Ok(CompactJson(ApprovalActionResponse {
        success: true,
        message: format!("Tool '{}' denied: {reason}", resolved.tool_name),
        tool_name: Some(resolved.tool_name),
        request_id: body.request_id,
    }))
}

async fn get_approval_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    Query(query): Query<ApprovalListQuery>,
) -> ApiResult<CompactJson<ApprovalListResponse>> {
    let pending_list = if let Some(sid) = query
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state.approval_service.get_pending_by_root_session(sid)
    } else {
        let mut agent_ids: Vec<String> = Vec::new();
        let mut seen_agents = HashSet::new();

        let mut push_agent = |id: String| {
            if !id.is_empty() && seen_agents.insert(id.clone()) {
                agent_ids.push(id);
            }
        };

        if let Ok(cfg) = state.config_store.load_config() {
            for id in cfg.agents.profiles.keys() {
                push_agent(id.clone());
            }
        }
        if let Ok(summary) = state.multi_agent_manager.list_agents_summary() {
            for agent in summary.agents {
                push_agent(agent.id);
            }
        }
        if let Some(Extension(ref agent_ctx)) = ctx {
            if let Some(ref id) = agent_ctx.agent_id {
                push_agent(id.clone());
            }
        }
        if let Some(hdr) = headers.get("x-agent-id").and_then(|v| v.to_str().ok()) {
            push_agent(hdr.trim().to_string());
        }
        push_agent("default".to_string());
        push_agent("main".to_string());

        let mut seen_requests = HashSet::new();
        let mut collected = Vec::new();
        for agent_id in agent_ids {
            for item in state.approval_service.get_all_pending_by_agent(&agent_id) {
                if seen_requests.insert(item.request_id.clone()) {
                    collected.push(item);
                }
            }
        }
        collected.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
        collected
    };

    let pending_approvals: Vec<PendingApprovalItem> =
        pending_list.iter().map(to_pending_item).collect();
    let count = pending_approvals.len();

    Ok(CompactJson(ApprovalListResponse {
        pending_approvals,
        count,
    }))
}
