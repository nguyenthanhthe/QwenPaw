//! Scheduled cron job CRUD, lifecycle control, dispatch targets, and execution history routes.
//!
//! Mirrors `src/qwenpaw/app/crons/api.py` and `src/qwenpaw/app/crons/manager.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use qwenpaw_agent::Workspace;
use qwenpaw_scheduler::JobsRepository;
use qwenpaw_storage::ChatRepository;
use qwenpaw_types::{
    CronDispatchTargetItem, CronDispatchTargetsResponse, CronExecutionRecord, CronJobSpec,
    CronJobState, CronJobView, QwenPawError,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{validate_required_fields, JsonBody, PathParamMap};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

/// Build the `/cron` sub-router (mounted at both `/api/cron` and `/api/agents/{agentId}/cron`).
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/cron/dispatch-targets", get(list_dispatch_targets))
        .route("/cron/jobs", get(list_jobs).post(create_job))
        .route(
            "/cron/jobs/{job_id}",
            get(get_job).put(replace_job).delete(delete_job),
        )
        .route("/cron/jobs/{job_id}/pause", post(pause_job))
        .route("/cron/jobs/{job_id}/resume", post(resume_job))
        .route("/cron/jobs/{job_id}/promote", post(promote_imported_job))
        .route("/cron/jobs/{job_id}/run", post(run_job))
        .route("/cron/jobs/{job_id}/state", get(get_job_state))
        .route("/cron/jobs/{job_id}/history", get(get_job_history))
}

#[derive(Debug, Default, Deserialize)]
pub struct DispatchTargetsQuery {
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn path_agent_id<'a>(
    ctx: &'a Option<Extension<RequestAgentContext>>,
    params: &'a PathParamMap,
) -> Option<&'a str> {
    params
        .get("agentId")
        .or_else(|| ctx.as_ref().and_then(|e| e.0.path_agent_id.as_deref()))
}

fn map_cron_save_err(err: QwenPawError) -> ApiError {
    match err {
        QwenPawError::Validation(msg) | QwenPawError::Config(msg) => {
            ApiError::with_message(StatusCode::UNPROCESSABLE_ENTITY, msg)
        }
        other => ApiError::from(other),
    }
}

async fn lookup_job(ws: &Workspace, job_id: &str) -> ApiResult<Option<CronJobSpec>> {
    let cm = ws.cron_manager.read().await.clone();
    if let Some(cm) = cm {
        Ok(cm.get_job(job_id).await?)
    } else {
        Ok(ws.jobs_repo.get_job(job_id).await?)
    }
}

async fn lookup_state(ws: &Workspace, job_id: &str) -> ApiResult<CronJobState> {
    let cm = ws.cron_manager.read().await.clone();
    if let Some(cm) = cm {
        Ok(cm.get_state(job_id).await?)
    } else {
        Ok(CronJobState::default())
    }
}

// ---------------------------------------------------------------------------
// Portability review gate helpers (crons/manager.py parity)
// ---------------------------------------------------------------------------

fn portability_candidates(job: &CronJobSpec) -> Vec<&serde_json::Map<String, Value>> {
    let mut out = Vec::new();
    for container in [&job.meta, &job.dispatch.meta] {
        if let Some(Value::Object(map)) = container.get("portability") {
            if !out.contains(&map) {
                out.push(map);
            }
        }
    }
    out
}

fn has_imported_provenance(portability: &serde_json::Map<String, Value>) -> bool {
    let non_empty_str = |key: &str| {
        portability
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    non_empty_str("source") && non_empty_str("source_id")
}

fn primary_portability_metadata(job: &CronJobSpec) -> Option<serde_json::Map<String, Value>> {
    let candidates = portability_candidates(job);
    candidates
        .iter()
        .copied()
        .find(|m| has_imported_provenance(m))
        .or_else(|| candidates.first().copied())
        .cloned()
}

fn request_context_map(job: &CronJobSpec) -> BTreeMap<String, Value> {
    job.request
        .as_ref()
        .and_then(|r| r.extra.get("request_context"))
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

fn request_review_marker(job: &CronJobSpec) -> Option<bool> {
    job.request
        .as_ref()
        .and_then(|r| r.extra.get("request_context"))
        .and_then(Value::as_object)
        .and_then(|ctx| ctx.get("portability_review_required"))
        .and_then(Value::as_bool)
}

fn requires_portability_review(job: &CronJobSpec) -> bool {
    if job
        .meta
        .get("portability_review_required")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return true;
    }

    let candidates = portability_candidates(job);
    let req_marker = request_review_marker(job);
    if candidates.is_empty() {
        return req_marker == Some(true);
    }

    if candidates.iter().any(|p| {
        p.get("requires_review").and_then(Value::as_bool) == Some(true)
            || p.get("safety").and_then(Value::as_str) == Some("disabled_until_explicit_promotion")
    }) {
        return true;
    }

    let imported = candidates.iter().any(|p| has_imported_provenance(p));
    if !imported {
        return req_marker == Some(true);
    }

    let explicitly_promoted = req_marker == Some(false)
        && candidates.iter().all(|p| {
            p.get("requires_review").and_then(Value::as_bool) == Some(false)
                && p.get("safety").and_then(Value::as_str) == Some("reviewed_disabled")
                && p.get("promoted_at")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
        });
    !explicitly_promoted
}

fn with_portability_review(job: &CronJobSpec, pending: bool, actor: Option<&str>) -> CronJobSpec {
    let mut updated = job.clone();
    let mut portability = primary_portability_metadata(&updated).unwrap_or_default();
    portability.insert("requires_review".to_string(), Value::Bool(pending));
    portability.insert(
        "safety".to_string(),
        Value::String(
            if pending {
                "disabled_until_explicit_promotion"
            } else {
                "reviewed_disabled"
            }
            .to_string(),
        ),
    );
    if pending {
        portability.remove("promoted_at");
        portability.remove("promoted_by");
        updated
            .meta
            .insert("portability_review_required".to_string(), Value::Bool(true));
    } else {
        portability.insert(
            "promoted_at".to_string(),
            Value::String(Utc::now().to_rfc3339()),
        );
        if let Some(actor_name) = actor {
            portability.insert(
                "promoted_by".to_string(),
                Value::String(actor_name.to_string()),
            );
        }
        updated.meta.remove("portability_review_required");
    }

    let pval = Value::Object(portability);
    updated.meta.insert("portability".to_string(), pval.clone());
    updated
        .dispatch
        .meta
        .insert("portability".to_string(), pval);
    if let Some(ref mut req) = updated.request {
        let mut ctx = request_context_map(job);
        ctx.insert(
            "portability_review_required".to_string(),
            Value::Bool(pending),
        );
        let ctx_obj: serde_json::Map<String, Value> = ctx.into_iter().collect();
        req.extra
            .insert("request_context".to_string(), Value::Object(ctx_obj));
    }
    updated.enabled = false;
    updated
}

fn assert_promotion_workspace_is_local(job: &CronJobSpec) -> ApiResult<()> {
    let portability = primary_portability_metadata(job).unwrap_or_default();
    let requires_mapping = portability
        .get("source_cwd_remote_or_unverified")
        .and_then(Value::as_bool)
        == Some(true)
        || portability
            .get("source_cwd_binding")
            .and_then(Value::as_str)
            == Some("omitted_remote_or_unverified");
    if !requires_mapping {
        return Ok(());
    }

    let project_dir = job
        .request
        .as_ref()
        .and_then(|r| r.extra.get("request_context"))
        .and_then(Value::as_object)
        .and_then(|ctx| ctx.get("project_dir"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(raw_dir) = project_dir else {
        return Err(ApiError::conflict(
            "Remote or unverified imported cron jobs require an explicit local project_dir before promotion",
        ));
    };

    let candidate = PathBuf::from(raw_dir);
    let resolved = std::fs::canonicalize(&candidate).map_err(|_| {
        ApiError::conflict("The explicit local project_dir cannot be resolved before promotion")
    })?;
    if !resolved.is_dir() {
        return Err(ApiError::conflict(
            "The explicit local project_dir must be an existing directory before promotion",
        ));
    }
    Ok(())
}

fn validate_review_gate_update(
    previous: Option<&CronJobSpec>,
    replacement: &CronJobSpec,
) -> ApiResult<()> {
    if requires_portability_review(replacement) {
        if replacement.enabled {
            return Err(ApiError::conflict(format!(
                "Imported cron jobs must remain disabled until explicit promotion: {}",
                replacement.id.as_deref().unwrap_or("")
            )));
        }
        if let Some(prev) = previous {
            if requires_portability_review(prev) {
                let canonical = with_portability_review(replacement, true, None);
                if &canonical != replacement {
                    return Err(ApiError::conflict(format!(
                        "The portability review gate can only be cleared by promote_imported_job: {}",
                        prev.id.as_deref().unwrap_or("")
                    )));
                }
            }
        }
        return Ok(());
    }
    if let Some(prev) = previous {
        if requires_portability_review(prev) {
            return Err(ApiError::conflict(format!(
                "The portability review gate can only be cleared by promote_imported_job: {}",
                prev.id.as_deref().unwrap_or("")
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------

async fn list_dispatch_targets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(query): Query<DispatchTargetsQuery>,
) -> ApiResult<CompactJson<CronDispatchTargetsResponse>> {
    let limit = query.limit.unwrap_or(500);
    if !(1..=2000).contains(&limit) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("limit".to_string()),
            ],
            msg: "limit must be between 1 and 2000".to_string(),
            input: json!(limit),
        }]));
    }

    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let chats = ws
        .chat_repo
        .filter_chats(None, query.channel.as_deref(), None)
        .await?;

    let kw = query
        .keyword
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for chat in chats {
        if !kw.is_empty() {
            let haystack = format!("{} {} {}", chat.channel, chat.user_id, chat.session_id)
                .to_ascii_lowercase();
            if !haystack.contains(&kw) {
                continue;
            }
        }
        let key = (
            chat.channel.clone(),
            chat.user_id.clone(),
            chat.session_id.clone(),
        );
        if seen.insert(key) {
            items.push(CronDispatchTargetItem {
                channel: chat.channel,
                user_id: chat.user_id,
                session_id: chat.session_id,
            });
            if items.len() >= limit {
                break;
            }
        }
    }

    let channel_set: BTreeSet<String> = items.iter().map(|i| i.channel.clone()).collect();
    let mut channels: Vec<String> = channel_set.into_iter().collect();
    if !channels.iter().any(|c| c == "console") {
        channels.insert(0, "console".to_string());
    }

    Ok(CompactJson(CronDispatchTargetsResponse { channels, items }))
}

async fn list_jobs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Vec<CronJobSpec>>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let jobs = ws.jobs_repo.list_jobs().await?;
    Ok(CompactJson(jobs))
}

async fn get_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<CronJobView>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    let Some(spec) = lookup_job(&ws, job_id).await? else {
        return Err(ApiError::not_found_detail("job not found"));
    };
    let job_state = lookup_state(&ws, job_id).await?;
    Ok(CompactJson(CronJobView {
        spec,
        state: job_state,
    }))
}

async fn create_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<CronJobSpec>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    validate_required_fields(&raw, &["name", "schedule", "dispatch"])?;
    let mut spec: CronJobSpec = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    // Server generates id; ignore client-provided spec.id.
    spec.id = Some(Uuid::new_v4().to_string());
    validate_review_gate_update(None, &spec)?;

    let cm = ws.cron_manager.read().await.clone();
    let created = if let Some(cm) = cm {
        cm.create_job(spec).await.map_err(map_cron_save_err)?
    } else {
        ws.jobs_repo
            .upsert_job(spec)
            .await
            .map_err(map_cron_save_err)?
    };
    Ok(CompactJson(created))
}

async fn replace_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<CronJobSpec>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?.to_string();
    validate_required_fields(&raw, &["name", "schedule", "dispatch"])?;

    let has_explicit_share_session = raw
        .get("runtime")
        .and_then(Value::as_object)
        .is_some_and(|rt| rt.contains_key("share_session"));

    let mut spec: CronJobSpec = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    if let Some(ref body_id) = spec.id {
        if body_id != &job_id {
            return Err(ApiError::bad_request("job_id mismatch"));
        }
    } else {
        spec.id = Some(job_id.clone());
    }

    let previous = lookup_job(&ws, &job_id).await?;
    if let Some(ref prev) = previous {
        if !has_explicit_share_session {
            spec.runtime.share_session = prev.runtime.share_session;
        }
    }
    validate_review_gate_update(previous.as_ref(), &spec)?;

    let cm = ws.cron_manager.read().await.clone();
    let saved = if let Some(cm) = cm {
        if previous.is_some() {
            cm.update_job(&job_id, spec)
                .await
                .map_err(map_cron_save_err)?
        } else {
            cm.create_job(spec).await.map_err(map_cron_save_err)?
        }
    } else {
        ws.jobs_repo
            .upsert_job(spec)
            .await
            .map_err(map_cron_save_err)?
    };
    Ok(CompactJson(saved))
}

async fn delete_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    let cm = ws.cron_manager.read().await.clone();
    let ok = if let Some(cm) = cm {
        cm.delete_job(job_id).await?
    } else {
        ws.jobs_repo.delete_job(job_id).await?
    };
    if !ok {
        return Err(ApiError::not_found_detail("job not found"));
    }
    Ok(CompactJson(json!({"deleted": true})))
}

async fn pause_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    let Some(mut job) = lookup_job(&ws, job_id).await? else {
        return Err(ApiError::not_found_detail("job not found"));
    };
    let cm = ws.cron_manager.read().await.clone();
    if let Some(cm) = cm {
        cm.pause_job(job_id).await?;
    } else {
        job.enabled = false;
        ws.jobs_repo.upsert_job(job).await?;
    }
    Ok(CompactJson(json!({"paused": true})))
}

async fn resume_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    let Some(mut job) = lookup_job(&ws, job_id).await? else {
        return Err(ApiError::not_found_detail("job not found"));
    };
    if requires_portability_review(&job) {
        return Err(ApiError::conflict(format!(
            "Imported cron job requires explicit promotion before execution or enablement: {job_id}"
        )));
    }
    let cm = ws.cron_manager.read().await.clone();
    if let Some(cm) = cm {
        cm.resume_job(job_id).await?;
    } else {
        job.enabled = true;
        ws.jobs_repo.upsert_job(job).await?;
    }
    Ok(CompactJson(json!({"resumed": true})))
}

async fn promote_imported_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<CronJobSpec>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    let Some(job) = lookup_job(&ws, job_id).await? else {
        return Err(ApiError::not_found_detail("job not found"));
    };
    if !requires_portability_review(&job) {
        return Err(ApiError::conflict(format!(
            "Job does not require promotion: {job_id}"
        )));
    }
    assert_promotion_workspace_is_local(&job)?;

    let promoted = with_portability_review(&job, false, Some("cron-api"));
    let cm = ws.cron_manager.read().await.clone();
    let saved = if let Some(cm) = cm {
        cm.update_job(job_id, promoted).await?
    } else {
        ws.jobs_repo.upsert_job(promoted).await?
    };
    Ok(CompactJson(saved))
}

async fn run_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?.to_string();
    let Some(job) = lookup_job(&ws, &job_id).await? else {
        return Err(ApiError::not_found_detail("job not found"));
    };
    if requires_portability_review(&job) {
        return Err(ApiError::conflict(format!(
            "Imported cron job requires explicit promotion before execution or enablement: {job_id}"
        )));
    }
    let cm = ws.cron_manager.read().await.clone();
    if let Some(cm) = cm {
        tokio::spawn(async move {
            let _ = cm.run_job_now(&job_id).await;
        });
    }
    Ok(CompactJson(json!({"started": true})))
}

async fn get_job_state(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<CronJobState>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    if lookup_job(&ws, job_id).await?.is_none() {
        return Err(ApiError::not_found_detail("job not found"));
    }
    let st = lookup_state(&ws, job_id).await?;
    Ok(CompactJson(st))
}

async fn get_job_history(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Vec<CronExecutionRecord>>> {
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;
    if lookup_job(&ws, job_id).await?.is_none() {
        return Err(ApiError::not_found_detail("job not found"));
    }
    let cm = ws.cron_manager.read().await.clone();
    let history = if let Some(cm) = cm {
        cm.get_history(job_id, 50).await?
    } else {
        ws.jobs_repo.get_history(job_id, 50).await?
    };
    Ok(CompactJson(history))
}
