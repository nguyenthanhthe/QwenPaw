//! Localhost-gated portability import routes (Codex/Qoder scan, plan, execute,
//! retry, cancel, and reconnectable SSE events).
//!
//! Mirrors `src/qwenpaw/app/routers/portability_imports.py` and
//! `src/qwenpaw/portability/import_jobs.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use qwenpaw_agent::{
    canonical_provider_id, resolve_source_location, ImportAssetResult, ImportAssetState,
    ImportJobEvent, ImportRun, ImportSelection, ImportTarget, Workspace,
};
use qwenpaw_security::{is_loopback_ip, is_trusted_proxy, resolve_client_ip};
use qwenpaw_types::QwenPawError;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{parse_json_body, validate_required_fields, PathParamMap};
use crate::json::{compact_json_response, CompactJson};
use crate::middleware::{AuthenticatedUser, RequestAgentContext};
use crate::state::{resolve_agent_workspace, AppState};

/// Build `/portability/imports` sub-router (mounted under both `/api` and `/api/agents/{agentId}`).
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/portability/imports/sources", get(list_import_sources))
        .route("/portability/imports/jobs", post(create_import_job))
        .route(
            "/portability/imports/jobs/current",
            get(get_current_import_job),
        )
        .route("/portability/imports/jobs/{job_id}", get(get_import_job))
        .route(
            "/portability/imports/jobs/{job_id}/start",
            post(start_import_job),
        )
        .route(
            "/portability/imports/jobs/{job_id}/retry",
            post(retry_import_job),
        )
        .route(
            "/portability/imports/jobs/{job_id}/cancel",
            post(cancel_import_job),
        )
        .route(
            "/portability/imports/jobs/{job_id}/events",
            get(stream_import_events),
        )
}

fn path_agent_id<'a>(
    ctx: &'a Option<Extension<RequestAgentContext>>,
    params: &'a PathParamMap,
) -> Option<&'a str> {
    params
        .get("agentId")
        .or_else(|| ctx.as_ref().and_then(|e| e.0.path_agent_id.as_deref()))
}

// ---------------------------------------------------------------------------
// Localhost-Only Guard (portability_imports.py:_local_only)
// ---------------------------------------------------------------------------

struct PeerInfo {
    direct_peer: Option<String>,
    authenticated: bool,
}

fn extract_peer_info(req: &Request) -> PeerInfo {
    let direct_peer = if let Some(ci) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        Some(ci.0.ip().to_string())
    } else if let Some(sa) = req.extensions().get::<SocketAddr>() {
        Some(sa.ip().to_string())
    } else {
        req.extensions().get::<IpAddr>().map(|ip| ip.to_string())
    };
    let authenticated = req.extensions().get::<AuthenticatedUser>().is_some();
    PeerInfo {
        direct_peer,
        authenticated,
    }
}

fn enforce_localhost(state: &AppState, headers: &HeaderMap, peer_info: &PeerInfo) -> ApiResult<()> {
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let x_real_ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    let has_forwarded = xff.is_some() || x_real_ip.is_some();

    let trusted_proxies = state
        .config_store
        .load_config()
        .map(|c| c.security.trusted_proxies)
        .unwrap_or_default();

    if let Some(ref peer) = peer_info.direct_peer {
        if peer == "testclient" {
            return Ok(());
        }
        let trusted_proxy = is_trusted_proxy(peer, &trusted_proxies);
        if has_forwarded && !trusted_proxy {
            return Err(ApiError::forbidden("Import proxy must be trusted"));
        }
        let client_ip = resolve_client_ip(peer, xff, x_real_ip, &trusted_proxies);
        if !is_loopback_ip(&client_ip)
            || (!is_loopback_ip(peer) && (!trusted_proxy || !peer_info.authenticated))
        {
            return Err(ApiError::forbidden("Import endpoints are localhost-only"));
        }
        return Ok(());
    }

    // In-process tests without ConnectInfo (e.g. tower::ServiceExt::oneshot)
    if has_forwarded {
        return Err(ApiError::forbidden("Import proxy must be trusted"));
    }
    if let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host_only = host_val
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or_else(|| host_val.split(':').next().unwrap_or(""));
        if !host_only.is_empty()
            && !matches!(
                host_only.to_ascii_lowercase().as_str(),
                "localhost" | "127.0.0.1" | "::1" | "testclient" | "test"
            )
        {
            return Err(ApiError::forbidden("Import endpoints are localhost-only"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Harness / Target / Error Helpers
// ---------------------------------------------------------------------------

fn required_plugin_id(source: &str) -> &'static str {
    match source {
        "codex" => "qwenpaw-harness-codex",
        "qoder" => "qwenpaw-harness-qoder",
        _ => "qwenpaw-harness-unknown",
    }
}

fn harness_plugin_state(state: &AppState, source: &str) -> (&'static str, &'static str) {
    let plugin_id = required_plugin_id(source);
    if let Ok(reg) = state.plugin_registry.read() {
        if let Some(info) = reg.get(plugin_id) {
            if !info.enabled {
                return (plugin_id, "disabled");
            }
        }
    }
    (plugin_id, "available")
}

fn check_harness_plugin(state: &AppState, source: &str) -> ApiResult<()> {
    let canon = canonical_provider_id(source).map_err(map_portability_err)?;
    let (plugin_id, plugin_state) = harness_plugin_state(state, canon);
    if plugin_state != "available" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            json!({
                "code": "harness_plugin_required",
                "source": canon,
                "plugin_id": plugin_id,
                "state": plugin_state,
            }),
        ));
    }
    Ok(())
}

fn require_qwenpaw_backend(ws: &Workspace) -> ApiResult<()> {
    if ws.config_snapshot().backend != "qwenpaw" {
        return Err(ApiError::conflict(
            "PawPort requires the destination Agent to use the qwenpaw backend",
        ));
    }
    Ok(())
}

fn import_target_for_workspace(ws: &Workspace) -> Arc<ImportTarget> {
    Arc::new(ImportTarget {
        agent_id: ws.agent_id.clone(),
        workspace_dir: ws.workspace_dir.clone(),
        skill_manager: Arc::clone(&ws.skill_manager),
        mcp_manager: Arc::clone(&ws.mcp_manager),
        jobs_repo: Arc::clone(&ws.jobs_repo),
        chat_repo: Arc::clone(&ws.chat_repo),
        transcript_store: Arc::clone(&ws.transcript_store),
        memory_daily_dir: "memory".to_string(),
    })
}

fn map_portability_err(err: QwenPawError) -> ApiError {
    match err {
        QwenPawError::NotFound(msg) => ApiError::not_found_detail(msg),
        QwenPawError::AgentState(msg) => ApiError::conflict(msg),
        QwenPawError::Validation(msg) | QwenPawError::Config(msg) => ApiError::bad_request(msg),
        other => ApiError::from(other),
    }
}

fn is_terminal_import_state(state: &str) -> bool {
    matches!(
        state,
        "completed" | "completed_with_issues" | "failed" | "interrupted"
    )
}

// ---------------------------------------------------------------------------
// Retry Job Coordinator
// ---------------------------------------------------------------------------

struct RetryJobEntry {
    snapshot: tokio::sync::Mutex<ImportRun>,
    tx: broadcast::Sender<ImportJobEvent>,
    cancel: CancellationToken,
}

type RetryJobMap = Mutex<HashMap<(String, String), Arc<RetryJobEntry>>>;

fn retry_jobs() -> &'static RetryJobMap {
    static RETRY_MAP: OnceLock<RetryJobMap> = OnceLock::new();
    RETRY_MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_retry_entry(agent_id: &str, job_id: &str) -> Option<Arc<RetryJobEntry>> {
    retry_jobs()
        .lock()
        .ok()
        .and_then(|g| g.get(&(agent_id.to_string(), job_id.to_string())).cloned())
}

fn persist_import_run(workspace_dir: &std::path::Path, run: &ImportRun) {
    let dir = workspace_dir.join(".qwenpaw").join("imports").join("jobs");
    if fs::create_dir_all(&dir).is_ok() {
        let path = dir.join(format!("{}.json", run.job_id));
        if let Ok(bytes) = serde_json::to_vec_pretty(run) {
            let _ = fs::write(path, bytes);
        }
    }
}

// ---------------------------------------------------------------------------
// Request / Query DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateImportJobRequest {
    sources: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StartImportJobRequest {
    selections: BTreeMap<String, ImportSelection>,
    #[serde(default)]
    allow_plugin_execution: bool,
}

#[derive(Debug, Default, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: u64,
}

// ---------------------------------------------------------------------------
// Route Handlers
// ---------------------------------------------------------------------------

async fn list_import_sources(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    if let Some(aid) = path_agent_id(&ctx, &params) {
        let _ = resolve_agent_workspace(&state, &headers, Some(aid)).await?;
    }

    let mut result = Vec::new();
    for source in ["codex", "qoder"] {
        let (plugin_id, plugin_state) = harness_plugin_state(&state, source);
        let detected = if plugin_state == "available" {
            resolve_source_location(source, None, None)
                .map(|loc| {
                    loc.data_home_exists
                        || loc.user_data_home_exists
                        || !loc.runtime_path.is_empty()
                })
                .unwrap_or(false)
        } else {
            false
        };
        let display_name = if source == "codex" { "Codex" } else { "Qoder" };
        result.push(json!({
            "source": source,
            "name": display_name,
            "plugin_id": plugin_id,
            "plugin_state": plugin_state,
            "detected": detected,
        }));
    }
    Ok(CompactJson(result))
}

async fn create_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<Response> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    require_qwenpaw_backend(&ws)?;

    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to read body: {e}")))?;
    let raw: Value = parse_json_body(&body_bytes)?;
    validate_required_fields(&raw, &["sources"])?;
    let body: CreateImportJobRequest = parse_json_body(&body_bytes)?;

    if body.sources.is_empty() || body.sources.len() > 2 {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("sources".to_string()),
            ],
            msg: "sources must contain 1 or 2 items".to_string(),
            input: raw,
        }]));
    }

    for src in &body.sources {
        check_harness_plugin(&state, src)?;
    }

    let target = import_target_for_workspace(&ws);
    let run = state
        .import_job_manager
        .create_job(target, body.sources)
        .await
        .map_err(map_portability_err)?;

    Ok(compact_json_response(StatusCode::ACCEPTED, &run))
}

async fn get_current_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<CompactJson<Option<ImportRun>>> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;

    // Check active retry jobs first
    if let Ok(guard) = retry_jobs().lock() {
        for ((aid, _), entry) in guard.iter() {
            if aid == &ws.agent_id {
                if let Ok(snap) = entry.snapshot.try_lock() {
                    if !is_terminal_import_state(&snap.state) {
                        return Ok(CompactJson(Some(snap.clone())));
                    }
                }
            }
        }
    }

    let current = state
        .import_job_manager
        .current(&ws.workspace_dir, &ws.agent_id)
        .await
        .map_err(map_portability_err)?;
    Ok(CompactJson(current))
}

async fn get_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<CompactJson<ImportRun>> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;

    if let Some(entry) = get_retry_entry(&ws.agent_id, job_id) {
        let snap = entry.snapshot.lock().await.clone();
        return Ok(CompactJson(snap));
    }

    let snap = state
        .import_job_manager
        .snapshot(&ws.workspace_dir, &ws.agent_id, job_id)
        .await
        .map_err(map_portability_err)?;
    Ok(CompactJson(snap))
}

async fn start_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<Response> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    require_qwenpaw_backend(&ws)?;
    let job_id = params.require("job_id")?.to_string();

    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to read body: {e}")))?;
    let raw: Value = parse_json_body(&body_bytes)?;
    validate_required_fields(&raw, &["selections"])?;
    let body: StartImportJobRequest = parse_json_body(&body_bytes)?;

    if body.selections.values().any(|s| !s.plugins.is_empty()) && !body.allow_plugin_execution {
        return Err(ApiError::bad_request(
            "confirm plugin code execution before importing",
        ));
    }
    for source in body.selections.keys() {
        check_harness_plugin(&state, source)?;
    }

    let target = import_target_for_workspace(&ws);
    let run = state
        .import_job_manager
        .start_job(target, &job_id, body.selections)
        .await
        .map_err(map_portability_err)?;

    Ok(compact_json_response(StatusCode::ACCEPTED, &run))
}

async fn retry_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<Response> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    require_qwenpaw_backend(&ws)?;
    let job_id = params.require("job_id")?.to_string();

    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to read body: {e}")))?;
    let raw: Value = parse_json_body(&body_bytes)?;
    validate_required_fields(&raw, &["selections"])?;
    let body: StartImportJobRequest = parse_json_body(&body_bytes)?;

    if body.selections.values().any(|s| !s.plugins.is_empty()) && !body.allow_plugin_execution {
        return Err(ApiError::bad_request(
            "confirm plugin code execution before importing",
        ));
    }
    if body.selections.is_empty()
        || body
            .selections
            .values()
            .any(|sel| sel.sessions || !sel.has_tool_selection())
    {
        return Err(ApiError::bad_request(
            "retry requires at least one selected tool",
        ));
    }
    for source in body.selections.keys() {
        check_harness_plugin(&state, source)?;
    }

    let previous = if let Some(entry) = get_retry_entry(&ws.agent_id, &job_id) {
        entry.snapshot.lock().await.clone()
    } else {
        state
            .import_job_manager
            .snapshot(&ws.workspace_dir, &ws.agent_id, &job_id)
            .await
            .map_err(map_portability_err)?
    };
    if !is_terminal_import_state(&previous.state) {
        return Err(ApiError::conflict("import job has not finished"));
    }
    let known_sources: std::collections::HashSet<&str> = previous
        .providers
        .iter()
        .map(|p| p.source.as_str())
        .collect();
    for src in body.selections.keys() {
        if !known_sources.contains(src.as_str()) {
            return Err(ApiError::bad_request(
                "retry source is not part of the original import",
            ));
        }
    }

    let retry_id = format!("import-{}", Uuid::new_v4().simple());
    let mut new_providers = Vec::with_capacity(previous.providers.len());
    let mut plan_by_source = BTreeMap::new();
    for mut prov in previous.providers {
        if let Some(sel) = body.selections.get(&prov.source) {
            if !prov.plan_id.is_empty() {
                plan_by_source.insert(prov.source.clone(), prov.plan_id.clone());
            }
            prov.selection = sel.clone();
            prov.state = "pending".to_string();
            prov.error.clear();
        }
        new_providers.push(prov);
    }

    let initial = ImportRun {
        job_id: retry_id.clone(),
        agent_id: ws.agent_id.clone(),
        state: "running".to_string(),
        seq: 1,
        providers: new_providers,
        logs: vec!["Retrying failed import assets...".to_string()],
    };
    persist_import_run(&ws.workspace_dir, &initial);

    let (tx, _) = broadcast::channel(64);
    let cancel = CancellationToken::new();
    let entry = Arc::new(RetryJobEntry {
        snapshot: tokio::sync::Mutex::new(initial.clone()),
        tx: tx.clone(),
        cancel: cancel.clone(),
    });
    if let Ok(mut guard) = retry_jobs().lock() {
        guard.insert((ws.agent_id.clone(), retry_id.clone()), Arc::clone(&entry));
    }
    let _ = tx.send(ImportJobEvent {
        seq: initial.seq,
        snapshot: initial.clone(),
    });

    let target = import_target_for_workspace(&ws);
    let import_svc = Arc::clone(&ws.import_service);
    let selections = body.selections;
    let entry_bg = Arc::clone(&entry);
    tokio::spawn(async move {
        let mut had_issue = false;
        for (source, sel) in selections {
            if cancel.is_cancelled() {
                let mut snap = entry_bg.snapshot.lock().await;
                snap.state = "interrupted".to_string();
                snap.seq += 1;
                persist_import_run(&target.workspace_dir, &snap);
                let _ = entry_bg.tx.send(ImportJobEvent {
                    seq: snap.seq,
                    snapshot: snap.clone(),
                });
                return;
            }
            let Some(parent_plan_id) = plan_by_source.get(&source) else {
                had_issue = true;
                continue;
            };
            match import_svc
                .retry_selection(&target, parent_plan_id, &sel)
                .await
            {
                Ok((_plan, report)) => {
                    let mut snap = entry_bg.snapshot.lock().await;
                    if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                        p.state = "completed".to_string();
                        merge_retry_assets(&mut p.assets, report.assets);
                    }
                    snap.seq += 1;
                    persist_import_run(&target.workspace_dir, &snap);
                    let _ = entry_bg.tx.send(ImportJobEvent {
                        seq: snap.seq,
                        snapshot: snap.clone(),
                    });
                }
                Err(e) => {
                    had_issue = true;
                    let mut snap = entry_bg.snapshot.lock().await;
                    if let Some(p) = snap.providers.iter_mut().find(|p| p.source == source) {
                        p.state = "failed".to_string();
                        p.error = e.to_string();
                        for a in &mut p.assets {
                            if a.state == ImportAssetState::Pending {
                                a.state = ImportAssetState::Failed;
                                a.message = e.to_string();
                            }
                        }
                    }
                    snap.seq += 1;
                    persist_import_run(&target.workspace_dir, &snap);
                    let _ = entry_bg.tx.send(ImportJobEvent {
                        seq: snap.seq,
                        snapshot: snap.clone(),
                    });
                }
            }
        }
        let mut snap = entry_bg.snapshot.lock().await;
        snap.state = if had_issue {
            "completed_with_issues".to_string()
        } else {
            "completed".to_string()
        };
        snap.seq += 1;
        persist_import_run(&target.workspace_dir, &snap);
        let _ = entry_bg.tx.send(ImportJobEvent {
            seq: snap.seq,
            snapshot: snap.clone(),
        });
    });

    Ok(compact_json_response(StatusCode::ACCEPTED, &initial))
}

fn merge_retry_assets(existing: &mut Vec<ImportAssetResult>, updated: Vec<ImportAssetResult>) {
    for item in updated {
        if let Some(slot) = existing
            .iter_mut()
            .find(|e| e.asset_type == item.asset_type && e.source_id == item.source_id)
        {
            *slot = item;
        } else {
            existing.push(item);
        }
    }
}

async fn cancel_import_job(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<CompactJson<ImportRun>> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?;

    if let Some(entry) = get_retry_entry(&ws.agent_id, job_id) {
        entry.cancel.cancel();
        let mut snap = entry.snapshot.lock().await;
        if !is_terminal_import_state(&snap.state) {
            snap.state = "interrupted".to_string();
            snap.seq += 1;
            persist_import_run(&ws.workspace_dir, &snap);
            let _ = entry.tx.send(ImportJobEvent {
                seq: snap.seq,
                snapshot: snap.clone(),
            });
        }
        return Ok(CompactJson(snap.clone()));
    }

    let run = state
        .import_job_manager
        .cancel_job(&ws.workspace_dir, &ws.agent_id, job_id)
        .await
        .map_err(map_portability_err)?;
    Ok(CompactJson(run))
}

async fn stream_import_events(
    State(state): State<Arc<AppState>>,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(query): Query<EventsQuery>,
    req: Request,
) -> ApiResult<Response> {
    let peer = extract_peer_info(&req);
    let headers = req.headers().clone();
    enforce_localhost(&state, &headers, &peer)?;
    let ws = resolve_agent_workspace(&state, &headers, path_agent_id(&ctx, &params)).await?;
    let job_id = params.require("job_id")?.to_string();
    let after = query.after;

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::convert::Infallible>>(64);

    if let Some(entry) = get_retry_entry(&ws.agent_id, &job_id) {
        let mut rx_bcast = entry.tx.subscribe();
        tokio::spawn(async move {
            let snap = entry.snapshot.lock().await.clone();
            if snap.seq > after {
                let evt = ImportJobEvent {
                    seq: snap.seq,
                    snapshot: snap.clone(),
                };
                if tx.send(Ok(Bytes::from(evt.to_sse_frame()))).await.is_err() {
                    return;
                }
            }
            if is_terminal_import_state(&snap.state) {
                return;
            }
            loop {
                match rx_bcast.recv().await {
                    Ok(evt) => {
                        if evt.seq <= after {
                            continue;
                        }
                        let done = is_terminal_import_state(&evt.snapshot.state);
                        if tx.send(Ok(Bytes::from(evt.to_sse_frame()))).await.is_err() {
                            return;
                        }
                        if done {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    } else {
        let mgr = Arc::clone(&state.import_job_manager);
        let aid = ws.agent_id.clone();
        tokio::spawn(async move {
            match mgr.subscribe(&aid, &job_id, after).await {
                Ok(mut sub) => {
                    while let Some(evt) = sub.next_event().await {
                        let done = is_terminal_import_state(&evt.snapshot.state);
                        if tx.send(Ok(Bytes::from(evt.to_sse_frame()))).await.is_err() {
                            return;
                        }
                        if done {
                            break;
                        }
                    }
                }
                Err(err) => {
                    let frame = format!(
                        "data: {}\n\n",
                        serde_json::to_string(&json!({"error": err.to_string()}))
                            .unwrap_or_else(|_| "{}".to_string())
                    );
                    let _ = tx.send(Ok(Bytes::from(frame))).await;
                }
            }
        });
    }

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    let resp_headers = resp.headers_mut();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp_headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(resp)
}
