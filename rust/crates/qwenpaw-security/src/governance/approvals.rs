//! Approval workflow data models, display metadata, and stateful pending-approval
//! management.
//!
//! Mirrors `src/qwenpaw/app/approvals/{models.py, display.py, service.py}`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use qwenpaw_types::constants::DEFAULT_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::tool_guard::{
    format_findings_summary, ApprovalDecision, ApprovalScope, ToolGuardResult,
};

const GC_PENDING_MAX_AGE_SECONDS: f64 = 1800.0;
const GC_MAX_PENDING: usize = 200;

/// Generic approval summary for non-ToolGuard approval sources (`app/approvals/models.py`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequestSummary {
    pub source_type: String,
    pub name: String,
    #[serde(default = "default_medium_severity")]
    pub severity: String,
    #[serde(default = "default_findings_count")]
    pub findings_count: usize,
    #[serde(default)]
    pub result_summary: String,
    #[serde(default)]
    pub payload: BTreeMap<String, Value>,
}

fn default_medium_severity() -> String {
    "medium".to_string()
}
fn default_findings_count() -> usize {
    1
}

/// Identity boundary applied when an approval is resolved (`app/approvals/service.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalIdentityPolicy {
    #[default]
    Agent,
    ExactRequester,
}

impl ApprovalIdentityPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::ExactRequester => "exact_requester",
        }
    }
}

/// Identity of the caller attempting to resolve or cancel an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalActor {
    pub session_id: String,
    pub root_session_id: String,
    pub user_id: String,
    pub channel: String,
    pub agent_id: String,
    #[serde(default)]
    pub is_admin: bool,
}

/// Error returned when a caller crosses an approval's identity boundary.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("approval caller does not match the original requester")]
pub struct ApprovalIdentityMismatchError;

/// Declarative approval rule describing how a tool/pattern should be gated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRule {
    pub tool_name: String,
    pub target_pattern: String,
    pub decision: ApprovalDecision,
    #[serde(default = "default_exact_scope")]
    pub scope: ApprovalScope,
    #[serde(default)]
    pub identity_policy: ApprovalIdentityPolicy,
    #[serde(default)]
    pub reason: String,
}

fn default_exact_scope() -> ApprovalScope {
    ApprovalScope::Exact
}

/// In-memory record for one pending or recently-resolved approval request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingApproval {
    pub request_id: String,
    pub session_id: String,
    pub root_session_id: String,
    pub owner_agent_id: String,
    pub user_id: String,
    pub channel: String,
    pub agent_id: String,
    pub tool_name: String,
    pub created_at: f64,
    #[serde(default = "default_approval_timeout")]
    pub timeout_seconds: f64,
    #[serde(default = "default_pending_status")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<f64>,
    #[serde(default)]
    pub result_summary: String,
    #[serde(default)]
    pub findings_count: usize,
    #[serde(default = "default_medium_severity")]
    pub severity: String,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
    #[serde(default)]
    pub identity_policy: ApprovalIdentityPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ApprovalScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ApprovalDecision>,
}

fn default_approval_timeout() -> f64 {
    DEFAULT_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS
}
fn default_pending_status() -> String {
    "pending".to_string()
}

/// UI-facing presentation metadata extracted from a [`PendingApproval`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDisplayFields {
    pub tool_display_name: String,
    pub tool_source: String,
    pub exact_target: String,
    pub similar_target: String,
    pub is_generalized: bool,
    pub approval_behavior: String,
}

/// Extract UI-facing display fields (`app/approvals/display.py::approval_display_fields`).
pub fn approval_display_fields(pending: &PendingApproval) -> ApprovalDisplayFields {
    let display = pending.extra.get("display").and_then(Value::as_object);
    let get_str = |key: &str, default: &str| -> String {
        display
            .and_then(|m| m.get(key))
            .and_then(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                Value::Null => None,
                Value::String(_) => None,
                other => Some(other.to_string()),
            })
            .unwrap_or_else(|| default.to_string())
    };
    let is_generalized = display
        .and_then(|m| m.get("is_generalized"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    ApprovalDisplayFields {
        tool_display_name: get_str("tool_name", &pending.tool_name),
        tool_source: get_str("tool_source", "No rule hit"),
        exact_target: get_str("exact_target", ""),
        similar_target: get_str("similar_target", ""),
        is_generalized,
        approval_behavior: get_str("approval_behavior", "unknown"),
    }
}

/// Parameters for creating a new [`PendingApproval`].
#[derive(Debug, Clone)]
pub struct CreateApprovalParams {
    pub session_id: String,
    pub root_session_id: String,
    pub owner_agent_id: String,
    pub user_id: String,
    pub channel: String,
    pub agent_id: String,
    pub timeout_seconds: f64,
    pub extra: BTreeMap<String, Value>,
    pub identity_policy: ApprovalIdentityPolicy,
}

impl Default for CreateApprovalParams {
    fn default() -> Self {
        Self {
            session_id: String::new(),
            root_session_id: String::new(),
            owner_agent_id: String::new(),
            user_id: String::new(),
            channel: "console".to_string(),
            agent_id: "default".to_string(),
            timeout_seconds: DEFAULT_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS,
            extra: BTreeMap::new(),
            identity_policy: ApprovalIdentityPolicy::Agent,
        }
    }
}

fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Thread-safe store managing pending approval records and identity boundary checks.
#[derive(Debug, Default)]
pub struct ApprovalService {
    pending: Mutex<BTreeMap<String, PendingApproval>>,
}

impl ApprovalService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `actor` is authorized to resolve or cancel `pending`.
    pub fn actor_can_resolve(pending: &PendingApproval, actor: Option<&ApprovalActor>) -> bool {
        if pending.identity_policy == ApprovalIdentityPolicy::Agent {
            return actor.is_none_or(|a| a.agent_id == pending.agent_id);
        }
        let Some(actor) = actor else {
            return false;
        };
        if actor.is_admin {
            return true;
        }
        actor.agent_id == pending.agent_id
            && actor.user_id == pending.user_id
            && actor.channel == pending.channel
            && actor.session_id == pending.session_id
            && actor.root_session_id == pending.root_session_id
    }

    /// Create a pending approval from a [`ToolGuardResult`].
    pub fn create_pending(
        &self,
        params: CreateApprovalParams,
        tool_name: &str,
        result: &ToolGuardResult,
    ) -> PendingApproval {
        let request_id = Uuid::new_v4().to_string();
        let pending = PendingApproval {
            request_id: request_id.clone(),
            session_id: params.session_id,
            root_session_id: params.root_session_id,
            owner_agent_id: params.owner_agent_id,
            user_id: params.user_id,
            channel: params.channel,
            agent_id: params.agent_id,
            tool_name: tool_name.to_string(),
            created_at: now_epoch_f64(),
            timeout_seconds: params.timeout_seconds,
            status: "pending".to_string(),
            resolved_at: None,
            result_summary: format_findings_summary(result, 3),
            findings_count: result.findings_count(),
            severity: result.max_severity().as_str().to_string(),
            extra: params.extra,
            identity_policy: params.identity_policy,
            scope: None,
            decision: None,
        };
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(request_id, pending.clone());
        gc_pending_locked(&mut map);
        pending
    }

    /// Create a pending approval from a generic [`ApprovalRequestSummary`].
    pub fn create_pending_summary(
        &self,
        params: CreateApprovalParams,
        summary: &ApprovalRequestSummary,
    ) -> PendingApproval {
        let request_id = Uuid::new_v4().to_string();
        let mut merged_extra = BTreeMap::new();
        merged_extra.insert(
            "source_type".to_string(),
            Value::String(summary.source_type.clone()),
        );
        for (k, v) in &summary.payload {
            merged_extra.insert(k.clone(), v.clone());
        }
        for (k, v) in params.extra {
            merged_extra.insert(k, v);
        }
        let pending = PendingApproval {
            request_id: request_id.clone(),
            session_id: params.session_id,
            root_session_id: params.root_session_id,
            owner_agent_id: params.owner_agent_id,
            user_id: params.user_id,
            channel: params.channel,
            agent_id: params.agent_id,
            tool_name: summary.name.clone(),
            created_at: now_epoch_f64(),
            timeout_seconds: params.timeout_seconds,
            status: "pending".to_string(),
            resolved_at: None,
            result_summary: summary.result_summary.clone(),
            findings_count: summary.findings_count,
            severity: summary.severity.clone(),
            extra: merged_extra,
            identity_policy: params.identity_policy,
            scope: None,
            decision: None,
        };
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(request_id, pending.clone());
        gc_pending_locked(&mut map);
        pending
    }

    /// Resolve a pending approval atomically, enforcing [`ApprovalIdentityPolicy`]
    /// and expiration.
    pub fn resolve_request(
        &self,
        request_id: &str,
        mut decision: ApprovalDecision,
        mut scope: Option<ApprovalScope>,
        actor: Option<&ApprovalActor>,
    ) -> std::result::Result<Option<PendingApproval>, ApprovalIdentityMismatchError> {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let Some(existing) = map.get(request_id) else {
            return Ok(None);
        };
        if existing.identity_policy == ApprovalIdentityPolicy::ExactRequester
            && decision != ApprovalDecision::Timeout
            && !Self::actor_can_resolve(existing, actor)
        {
            return Err(ApprovalIdentityMismatchError);
        }
        let now = now_epoch_f64();
        let expired = now >= existing.created_at + existing.timeout_seconds;
        if expired {
            decision = ApprovalDecision::Timeout;
            scope = None;
        }
        let mut pending = map.remove(request_id).expect("checked above");
        pending.status = decision.as_str().to_string();
        pending.resolved_at = Some(now);
        pending.scope = scope;
        pending.decision = Some(decision);

        if expired {
            Ok(None)
        } else {
            Ok(Some(pending))
        }
    }

    pub fn get_request(&self, request_id: &str) -> Option<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.get(request_id).cloned()
    }

    /// Return the oldest pending approval for `session_id` (FIFO).
    pub fn get_pending_by_session(&self, session_id: &str) -> Option<PendingApproval> {
        self.list_pending_by_session(session_id).into_iter().next()
    }

    /// Return all pending approvals for `session_id`, sorted by creation time.
    pub fn list_pending_by_session(&self, session_id: &str) -> Vec<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<PendingApproval> = map
            .values()
            .filter(|p| p.session_id == session_id && p.status == "pending")
            .cloned()
            .collect();
        items.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
        items
    }

    /// Return all pending approvals for `root_session_id` and its children (FIFO).
    pub fn get_pending_by_root_session(&self, root_session_id: &str) -> Vec<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<PendingApproval> = map
            .values()
            .filter(|p| p.root_session_id == root_session_id && p.status == "pending")
            .cloned()
            .collect();
        items.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
        items
    }

    /// Return all pending approvals for `agent_id` across all sessions (FIFO).
    pub fn get_all_pending_by_agent(&self, agent_id: &str) -> Vec<PendingApproval> {
        let map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<PendingApproval> = map
            .values()
            .filter(|p| p.agent_id == agent_id && p.status == "pending")
            .cloned()
            .collect();
        items.sort_by(|a, b| a.created_at.total_cmp(&b.created_at));
        items
    }

    /// Cancel one owned pending request, enforcing identity policy.
    pub fn cancel_request(
        &self,
        request_id: &str,
        actor: &ApprovalActor,
    ) -> std::result::Result<bool, ApprovalIdentityMismatchError> {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let Some(existing) = map.get(request_id) else {
            return Ok(false);
        };
        if existing.status != "pending" {
            return Ok(false);
        }
        if !Self::actor_can_resolve(existing, Some(actor)) {
            return Err(ApprovalIdentityMismatchError);
        }
        map.remove(request_id);
        Ok(true)
    }

    /// Cancel all pending approvals for `root_session_id`. Returns number cancelled.
    pub fn cancel_all_pending_by_root_session(&self, root_session_id: &str) -> usize {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<String> = map
            .iter()
            .filter(|(_, p)| p.root_session_id == root_session_id && p.status == "pending")
            .map(|(k, _)| k.clone())
            .collect();
        let count = keys.len();
        for k in keys {
            map.remove(&k);
        }
        count
    }

    /// Cancel stale pending approvals matching `(session_id, tool_call_id)`.
    pub fn cancel_stale_pending_for_tool_call(
        &self,
        session_id: &str,
        tool_call_id: &str,
    ) -> usize {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<String> = map
            .iter()
            .filter(|(_, p)| {
                p.session_id == session_id
                    && p.status == "pending"
                    && p.extra
                        .get("tool_call")
                        .and_then(Value::as_object)
                        .and_then(|obj| obj.get("id"))
                        .and_then(Value::as_str)
                        == Some(tool_call_id)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = keys.len();
        for k in keys {
            map.remove(&k);
        }
        count
    }
}

fn gc_pending_locked(map: &mut BTreeMap<String, PendingApproval>) {
    let now = now_epoch_f64();
    let expired: Vec<String> = map
        .iter()
        .filter(|(_, v)| now - v.created_at > GC_PENDING_MAX_AGE_SECONDS)
        .map(|(k, _)| k.clone())
        .collect();
    for k in expired {
        map.remove(&k);
    }
    if map.len() > GC_MAX_PENDING {
        let overflow = map.len() - GC_MAX_PENDING;
        let mut ordered: Vec<(String, f64)> =
            map.iter().map(|(k, v)| (k.clone(), v.created_at)).collect();
        ordered.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (k, _) in ordered.into_iter().take(overflow) {
            map.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approval_service_enforces_exact_requester_and_display_fields() {
        let svc = ApprovalService::new();
        let mut extra = BTreeMap::new();
        extra.insert(
            "display".to_string(),
            json!({
                "tool_name": "Bash",
                "tool_source": "detection_rules",
                "exact_target": "git push origin main",
                "similar_target": "git push *",
                "is_generalized": true,
                "approval_behavior": "soft_risk",
            }),
        );
        let summary = ApprovalRequestSummary {
            source_type: "tool_guard".to_string(),
            name: "execute_shell_command".to_string(),
            severity: "HIGH".to_string(),
            findings_count: 1,
            result_summary: "Dangerous push".to_string(),
            payload: BTreeMap::new(),
        };
        let params = CreateApprovalParams {
            session_id: "s1".to_string(),
            root_session_id: "root1".to_string(),
            owner_agent_id: "a1".to_string(),
            user_id: "u1".to_string(),
            channel: "console".to_string(),
            agent_id: "a1".to_string(),
            timeout_seconds: 300.0,
            extra,
            identity_policy: ApprovalIdentityPolicy::ExactRequester,
        };
        let pending = svc.create_pending_summary(params, &summary);
        let disp = approval_display_fields(&pending);
        assert_eq!(disp.tool_display_name, "Bash");
        assert!(disp.is_generalized);
        assert_eq!(disp.similar_target, "git push *");

        // Mismatched actor rejected
        let wrong_actor = ApprovalActor {
            session_id: "s2".to_string(),
            root_session_id: "root1".to_string(),
            user_id: "u1".to_string(),
            channel: "console".to_string(),
            agent_id: "a1".to_string(),
            is_admin: false,
        };
        assert!(svc
            .resolve_request(
                &pending.request_id,
                ApprovalDecision::Approved,
                Some(ApprovalScope::Similar),
                Some(&wrong_actor)
            )
            .is_err());

        // Exact requester succeeds
        let ok_actor = ApprovalActor {
            session_id: "s1".to_string(),
            root_session_id: "root1".to_string(),
            user_id: "u1".to_string(),
            channel: "console".to_string(),
            agent_id: "a1".to_string(),
            is_admin: false,
        };
        let resolved = svc
            .resolve_request(
                &pending.request_id,
                ApprovalDecision::Approved,
                Some(ApprovalScope::Similar),
                Some(&ok_actor),
            )
            .unwrap()
            .unwrap();
        assert_eq!(resolved.status, "approved");
        assert_eq!(resolved.scope, Some(ApprovalScope::Similar));
    }
}
