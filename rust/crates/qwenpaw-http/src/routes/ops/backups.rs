//! Backup creation, listing, job orchestration, SSE progress streaming with heartbeats,
//! import/export/download, deletion, and restore routes.
//!
//! Mirrors `src/qwenpaw/app/routers/{backup,_backup_helpers}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;
use qwenpaw_storage::backup::restore_entry_bytes;
use qwenpaw_storage::{
    BackupJobPhase, BackupJobSnapshot, BackupJobStatus, BackupMeta, BackupScope, BackupSource,
};
use qwenpaw_types::constants::{normalize_resolved_path, PROJECT_NAME};
use qwenpaw_types::QwenPawError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{validate_required_fields, JsonBody, PathParamMap};
use crate::json::{compact_json_response, CompactJson};
use crate::routes::ops::plugins::extract_zip_to_map;
use crate::state::{AppState, BackupJobState};

const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const UPLOAD_TMP_MAX_AGE_SECS: u64 = 3600;
const TMP_UPLOAD_SUFFIX: &str = ".upload_tmp";
const TMP_TRUST_LEGACY_SUFFIX: &str = ".upload_tmp.trust_legacy";
const TMP_TRUST_FOREIGN_SUFFIX: &str = ".upload_tmp.trust_foreign";
const LOCAL_PROTECTED_CONFIG_KEYS: &[&str] = &["security", "mcp"];

/// Build `/backups` sub-router mounted under `/api/backups`.
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/backups", get(list_backups).post(create_backup_sync))
        .route("/backups/jobs", post(start_backup_job))
        .route("/backups/jobs/active", get(get_active_backup_job))
        .route("/backups/jobs/{job_id}", get(get_backup_job))
        .route("/backups/jobs/{job_id}/events", get(backup_job_events))
        .route("/backups/jobs/{job_id}/cancel", post(cancel_backup_job))
        .route("/backups/stream", post(create_backup_stream))
        .route("/backups/delete", post(delete_backups_batch))
        .route(
            "/backups/import",
            post(import_backup_route).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/backups/{backup_id}",
            get(get_backup_detail).delete(delete_single_backup),
        )
        .route("/backups/{backup_id}/restore", post(restore_backup))
        .route("/backups/{backup_id}/export", get(export_backup_route))
        .route("/backups/{backup_id}/download", get(export_backup_route))
}

// ---------------------------------------------------------------------------
// Broadcast / Cancel Registries for Active Backup Jobs
// ---------------------------------------------------------------------------

struct ActiveJobControl {
    tx: broadcast::Sender<BackupJobSnapshot>,
    cancel: CancellationToken,
}

fn job_controls() -> &'static Mutex<HashMap<String, ActiveJobControl>> {
    static CONTROLS: OnceLock<Mutex<HashMap<String, ActiveJobControl>>> = OnceLock::new();
    CONTROLS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_job_control(job_id: &str) -> (broadcast::Sender<BackupJobSnapshot>, CancellationToken) {
    let (tx, _) = broadcast::channel(64);
    let cancel = CancellationToken::new();
    if let Ok(mut guard) = job_controls().lock() {
        guard.insert(
            job_id.to_string(),
            ActiveJobControl {
                tx: tx.clone(),
                cancel: cancel.clone(),
            },
        );
    }
    (tx, cancel)
}

fn subscribe_job_control(job_id: &str) -> Option<broadcast::Receiver<BackupJobSnapshot>> {
    job_controls()
        .lock()
        .ok()
        .and_then(|g| g.get(job_id).map(|c| c.tx.subscribe()))
}

fn cancel_job_control(job_id: &str) {
    if let Ok(guard) = job_controls().lock() {
        if let Some(ctrl) = guard.get(job_id) {
            ctrl.cancel.cancel();
        }
    }
}

fn remove_job_control(job_id: &str) {
    if let Ok(mut guard) = job_controls().lock() {
        guard.remove(job_id);
    }
}

// ---------------------------------------------------------------------------
// Models & Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct CreateBackupRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    scope: BackupScope,
    #[serde(default)]
    agents: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DeleteBackupsRequest {
    ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RestoreBackupRequest {
    #[serde(default = "default_true")]
    include_agents: bool,
    #[serde(default)]
    agent_ids: Vec<String>,
    #[serde(default = "default_true")]
    include_global_config: bool,
    #[serde(default)]
    include_secrets: bool,
    #[serde(default = "default_true")]
    include_skill_pool: bool,
    #[serde(default)]
    default_workspace_dir: Option<String>,
    #[serde(default = "default_custom_mode")]
    mode: String,
    #[serde(default)]
    preserve_local_protected_config: Option<bool>,
    #[serde(default)]
    trust_mode: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_custom_mode() -> String {
    "custom".to_string()
}

#[derive(Debug, Clone, Serialize)]
struct BackupDetailResponse {
    #[serde(flatten)]
    meta: BackupMeta,
    archive_size_bytes: u64,
    file_count: usize,
    workspace_stats: BTreeMap<String, BTreeMap<String, Value>>,
}

fn strip_signature(mut meta: BackupMeta) -> BackupMeta {
    if meta.signature.is_none() {
        meta.accepted_via_trust = None;
    }
    meta.signature = None;
    meta
}

fn is_valid_backup_id(backup_id: &str) -> bool {
    !backup_id.is_empty()
        && !backup_id.contains('/')
        && !backup_id.contains('\\')
        && !backup_id.contains("..")
}

fn ensure_signing_key(state: &AppState) -> Vec<u8> {
    let _ = state.secret_store.try_encrypt("backup-key-init");
    let master_path = state.secret_store.master_key_file();
    if let Ok(raw) = fs::read_to_string(&master_path) {
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if bytes.len() == 32 {
                return bytes;
            }
        }
    }
    let fallback_path = state.secret_dir.join(".backup_signing_key");
    if let Ok(raw) = fs::read_to_string(&fallback_path) {
        if let Ok(bytes) = hex::decode(raw.trim()) {
            if bytes.len() == 32 {
                return bytes;
            }
        }
    }
    let key = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let _ = fs::create_dir_all(&state.secret_dir);
    let _ = fs::write(&fallback_path, &key);
    hex::decode(key).unwrap_or_else(|_| vec![0x42; 32])
}

fn gather_backup_sources(
    state: &AppState,
    req: &CreateBackupRequest,
) -> (Vec<BackupSource>, Vec<String>) {
    let mut sources = Vec::new();
    let mut selected_agents = Vec::new();

    if req.scope.include_global_config {
        let cfg_path = state.working_dir.join("config.json");
        if cfg_path.is_file() {
            sources.push(BackupSource {
                archive_prefix: PathBuf::from("config.json"),
                source_path: cfg_path,
            });
        }
    }

    if req.scope.include_skill_pool {
        let pool_dir = state.working_dir.join("skill_pool");
        if pool_dir.is_dir() {
            sources.push(BackupSource {
                archive_prefix: PathBuf::from("skill_pool"),
                source_path: pool_dir,
            });
        }
    }

    if req.scope.include_secrets && state.secret_dir.is_dir() {
        sources.push(BackupSource {
            archive_prefix: PathBuf::from("secrets"),
            source_path: state.secret_dir.clone(),
        });
    }

    if req.scope.include_agents {
        if let Ok(cfg) = state.config_store.load_config() {
            let ids: Vec<String> = if req.agents.is_empty() {
                cfg.agents.profiles.keys().cloned().collect()
            } else {
                req.agents
                    .iter()
                    .filter(|id| cfg.agents.profiles.contains_key(*id))
                    .cloned()
                    .collect()
            };
            for aid in ids {
                if let Some(profile) = cfg.agents.profiles.get(&aid) {
                    let ws_path = PathBuf::from(&profile.workspace_dir);
                    if ws_path.is_dir() {
                        sources.push(BackupSource {
                            archive_prefix: PathBuf::from("workspaces").join(&aid),
                            source_path: ws_path,
                        });
                        selected_agents.push(aid);
                    }
                }
            }
        }
    }

    (sources, selected_agents)
}

async fn has_active_backup_job(state: &AppState) -> bool {
    if state.restore_in_progress.load(Ordering::Acquire) {
        return true;
    }
    let guard = state.backup_jobs.read().await;
    guard.values().any(|job| {
        matches!(
            job.snapshot.status,
            BackupJobStatus::Pending | BackupJobStatus::Running
        )
    })
}

async fn update_job_snapshot(
    state: &AppState,
    tx: &broadcast::Sender<BackupJobSnapshot>,
    snap: BackupJobSnapshot,
) {
    {
        let mut guard = state.backup_jobs.write().await;
        if let Some(entry) = guard.get_mut(&snap.job_id) {
            entry.snapshot = snap.clone();
            if let Ok(val) = serde_json::to_value(&snap) {
                entry.events.push(val);
            }
        }
    }
    let _ = tx.send(snap);
}

async fn spawn_backup_job(
    state: Arc<AppState>,
    req: CreateBackupRequest,
) -> ApiResult<BackupJobSnapshot> {
    if has_active_backup_job(&state).await {
        return Err(ApiError::conflict(
            "A backup or restore operation is already in progress",
        ));
    }

    let job_id = format!("bjob-{}", Uuid::new_v4().simple());
    let backup_id = format!(
        "backup-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let (sources, selected_agents) = gather_backup_sources(&state, &req);
    let total_agents = selected_agents.len();

    let initial = BackupJobSnapshot {
        job_id: job_id.clone(),
        backup_id: backup_id.clone(),
        status: BackupJobStatus::Pending,
        phase: BackupJobPhase::Preparing,
        percent: 0,
        current_agent: None,
        agent_index: 0,
        total_agents,
        result: None,
        error: None,
    };

    let (tx, cancel) = register_job_control(&job_id);
    {
        let mut guard = state.backup_jobs.write().await;
        guard.insert(
            job_id.clone(),
            BackupJobState {
                snapshot: initial.clone(),
                events: vec![serde_json::to_value(&initial).unwrap_or(Value::Null)],
            },
        );
    }

    let st = Arc::clone(&state);
    let jid = job_id.clone();
    let bid = backup_id.clone();
    tokio::spawn(async move {
        let mut current = BackupJobSnapshot {
            job_id: jid.clone(),
            backup_id: bid,
            status: BackupJobStatus::Running,
            phase: BackupJobPhase::Preparing,
            percent: 5,
            current_agent: None,
            agent_index: 0,
            total_agents,
            result: None,
            error: None,
        };
        update_job_snapshot(&st, &tx, current.clone()).await;

        for (idx, aid) in selected_agents.iter().enumerate() {
            if cancel.is_cancelled() {
                current.status = BackupJobStatus::Failed;
                current.phase = BackupJobPhase::Done;
                current.error = Some("Backup cancelled".to_string());
                update_job_snapshot(&st, &tx, current).await;
                remove_job_control(&jid);
                return;
            }
            let pct = 10 + (((idx + 1) * 60) / total_agents.max(1)) as u8;
            current.phase = BackupJobPhase::Snapshotting;
            current.current_agent = Some(aid.clone());
            current.agent_index = idx + 1;
            current.percent = pct;
            update_job_snapshot(&st, &tx, current.clone()).await;
            tokio::task::yield_now().await;
        }

        if cancel.is_cancelled() {
            current.status = BackupJobStatus::Failed;
            current.phase = BackupJobPhase::Done;
            current.error = Some("Backup cancelled".to_string());
            update_job_snapshot(&st, &tx, current).await;
            remove_job_control(&jid);
            return;
        }

        current.phase = BackupJobPhase::Archiving;
        current.current_agent = None;
        current.percent = 80;
        update_job_snapshot(&st, &tx, current.clone()).await;

        let signing_key = ensure_signing_key(&st);
        let mgr = Arc::clone(&st.backup_manager);
        let req_clone = req.clone();
        let create_res = tokio::task::spawn_blocking(move || {
            mgr.create_backup(
                req_clone.name,
                req_clone.description,
                req_clone.scope,
                total_agents,
                PROJECT_NAME,
                &sources,
                Some(&signing_key),
            )
        })
        .await;

        match create_res {
            Ok(Ok((meta, _path))) => {
                let public_meta = strip_signature(meta);
                current.backup_id = public_meta.id.clone();
                current.status = BackupJobStatus::Completed;
                current.phase = BackupJobPhase::Done;
                current.percent = 100;
                current.result = Some(public_meta);
                current.error = None;
            }
            Ok(Err(e)) => {
                current.status = BackupJobStatus::Failed;
                current.phase = BackupJobPhase::Done;
                current.error = Some(e.to_string());
            }
            Err(e) => {
                current.status = BackupJobStatus::Failed;
                current.phase = BackupJobPhase::Done;
                current.error = Some(format!("Backup task failed: {e}"));
            }
        }

        update_job_snapshot(&st, &tx, current).await;
        remove_job_control(&jid);
    });

    Ok(initial)
}

fn legacy_event_from_snapshot(snapshot: &BackupJobSnapshot) -> Value {
    match snapshot.status {
        BackupJobStatus::Completed => json!({
            "type": "done",
            "meta": snapshot.result,
            "percent": 100,
        }),
        BackupJobStatus::Failed => json!({
            "type": "error",
            "message": snapshot.error.clone().unwrap_or_else(|| "Backup cancelled".to_string()),
        }),
        BackupJobStatus::Pending | BackupJobStatus::Running => {
            if matches!(
                snapshot.phase,
                BackupJobPhase::Archiving | BackupJobPhase::Signing | BackupJobPhase::Verifying
            ) {
                json!({
                    "type": "saving",
                    "percent": snapshot.percent,
                })
            } else if let Some(ref aid) = snapshot.current_agent {
                json!({
                    "type": "agent",
                    "agent_id": aid,
                    "index": snapshot.agent_index,
                    "total": snapshot.total_agents,
                    "percent": snapshot.percent,
                })
            } else {
                json!({
                    "type": "start",
                    "total_agents": snapshot.total_agents,
                    "percent": 0,
                })
            }
        }
    }
}

fn is_terminal_backup_status(status: BackupJobStatus) -> bool {
    matches!(status, BackupJobStatus::Completed | BackupJobStatus::Failed)
}

pub(crate) fn build_backup_sse_response(
    state: Arc<AppState>,
    job_id: String,
    legacy: bool,
    heartbeat_interval: Duration,
) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::convert::Infallible>>(64);
    let mut sub = subscribe_job_control(&job_id);

    tokio::spawn(async move {
        let current = {
            let guard = state.backup_jobs.read().await;
            guard.get(&job_id).map(|j| j.snapshot.clone())
        };
        if let Some(snap) = current {
            let payload = if legacy {
                legacy_event_from_snapshot(&snap)
            } else {
                serde_json::to_value(&snap).unwrap_or(Value::Null)
            };
            let frame = format!(
                "data: {}\n\n",
                serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
            );
            if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                return;
            }
            if is_terminal_backup_status(snap.status) {
                return;
            }
        }

        let Some(ref mut rx_bcast) = sub else {
            loop {
                tokio::time::sleep(heartbeat_interval).await;
                let snap_opt = {
                    let guard = state.backup_jobs.read().await;
                    guard.get(&job_id).map(|j| j.snapshot.clone())
                };
                match snap_opt {
                    Some(snap) if is_terminal_backup_status(snap.status) => {
                        let payload = if legacy {
                            legacy_event_from_snapshot(&snap)
                        } else {
                            serde_json::to_value(&snap).unwrap_or(Value::Null)
                        };
                        let frame = format!(
                            "data: {}\n\n",
                            serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
                        );
                        let _ = tx.send(Ok(Bytes::from(frame))).await;
                        return;
                    }
                    Some(_) => {
                        if tx
                            .send(Ok(Bytes::from_static(b": heartbeat\n\n")))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    None => return,
                }
            }
        };

        loop {
            match tokio::time::timeout(heartbeat_interval, rx_bcast.recv()).await {
                Ok(Ok(snap)) => {
                    let payload = if legacy {
                        legacy_event_from_snapshot(&snap)
                    } else {
                        serde_json::to_value(&snap).unwrap_or(Value::Null)
                    };
                    let frame = format!(
                        "data: {}\n\n",
                        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
                    );
                    if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                        return;
                    }
                    if is_terminal_backup_status(snap.status) {
                        return;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => return,
                Err(_) => {
                    if tx
                        .send(Ok(Bytes::from_static(b": heartbeat\n\n")))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn list_backups(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<BackupMeta>>> {
    let mgr = Arc::clone(&state.backup_manager);
    let list = tokio::task::spawn_blocking(move || mgr.list_backups())
        .await
        .map_err(|e| ApiError::internal(format!("Backup list join error: {e}")))??;
    let public: Vec<BackupMeta> = list.into_iter().map(strip_signature).collect();
    Ok(CompactJson(public))
}

async fn create_backup_sync(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<BackupMeta>> {
    validate_required_fields(&raw, &["name"])?;
    let req: CreateBackupRequest = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    if has_active_backup_job(&state).await {
        return Err(ApiError::conflict(
            "A backup or restore operation is already in progress",
        ));
    }

    let (sources, selected_agents) = gather_backup_sources(&state, &req);
    let agent_count = selected_agents.len();
    let signing_key = ensure_signing_key(&state);
    let mgr = Arc::clone(&state.backup_manager);

    let (meta, _) = tokio::task::spawn_blocking(move || {
        mgr.create_backup(
            req.name,
            req.description,
            req.scope,
            agent_count,
            PROJECT_NAME,
            &sources,
            Some(&signing_key),
        )
    })
    .await
    .map_err(|e| ApiError::internal(format!("Backup create join error: {e}")))??;

    Ok(CompactJson(strip_signature(meta)))
}

async fn start_backup_job(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<Response> {
    validate_required_fields(&raw, &["name"])?;
    let req: CreateBackupRequest = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    let snap = spawn_backup_job(state, req).await?;
    Ok(compact_json_response(StatusCode::ACCEPTED, &snap))
}

async fn get_active_backup_job(
    State(state): State<Arc<AppState>>,
) -> CompactJson<Option<BackupJobSnapshot>> {
    let guard = state.backup_jobs.read().await;
    let active = guard
        .values()
        .find(|j| {
            matches!(
                j.snapshot.status,
                BackupJobStatus::Pending | BackupJobStatus::Running
            )
        })
        .map(|j| j.snapshot.clone());
    CompactJson(active)
}

async fn get_backup_job(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<BackupJobSnapshot>> {
    let job_id = params.require("job_id")?;
    let guard = state.backup_jobs.read().await;
    let Some(job) = guard.get(job_id) else {
        return Err(ApiError::not_found_detail("Backup job not found"));
    };
    Ok(CompactJson(job.snapshot.clone()))
}

async fn backup_job_events(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<Response> {
    let job_id = params.require("job_id")?.to_string();
    {
        let guard = state.backup_jobs.read().await;
        if !guard.contains_key(&job_id) {
            return Err(ApiError::not_found_detail("Backup job not found"));
        }
    }
    Ok(build_backup_sse_response(
        state,
        job_id,
        false,
        SSE_HEARTBEAT_INTERVAL,
    ))
}

async fn cancel_backup_job(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<BackupJobSnapshot>> {
    let job_id = params.require("job_id")?;
    cancel_job_control(job_id);
    let mut guard = state.backup_jobs.write().await;
    let Some(job) = guard.get_mut(job_id) else {
        return Err(ApiError::not_found_detail("Backup job not found"));
    };
    if !is_terminal_backup_status(job.snapshot.status) {
        job.snapshot.status = BackupJobStatus::Failed;
        job.snapshot.phase = BackupJobPhase::Done;
        job.snapshot.error = Some("Backup cancelled".to_string());
    }
    Ok(CompactJson(job.snapshot.clone()))
}

async fn create_backup_stream(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<Response> {
    validate_required_fields(&raw, &["name"])?;
    let req: CreateBackupRequest = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    let snap = spawn_backup_job(Arc::clone(&state), req).await?;
    Ok(build_backup_sse_response(
        state,
        snap.job_id,
        true,
        SSE_HEARTBEAT_INTERVAL,
    ))
}

async fn delete_backups_batch(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["ids"])?;
    let req: DeleteBackupsRequest = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    let mut deleted = Vec::new();
    let mut failed = Vec::new();
    for id in req.ids {
        match state.backup_manager.delete_backup(&id) {
            Ok(true) => deleted.push(id),
            Ok(false) => failed.push(json!({"id": id, "reason": "Backup not found"})),
            Err(e) => failed.push(json!({"id": id, "reason": e.to_string()})),
        }
    }
    Ok(CompactJson(json!({"deleted": deleted, "failed": failed})))
}

async fn delete_single_backup(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let backup_id = params.require("backup_id")?;
    if !is_valid_backup_id(backup_id) {
        return Err(ApiError::bad_request("Invalid backup id"));
    }
    if !state.backup_manager.delete_backup(backup_id)? {
        return Err(ApiError::not_found_detail("Backup not found"));
    }
    Ok(CompactJson(json!({"deleted": true})))
}

async fn get_backup_detail(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<BackupDetailResponse>> {
    let backup_id = params.require("backup_id")?;
    if !is_valid_backup_id(backup_id) {
        return Err(ApiError::not_found_detail("Backup not found"));
    }
    let mgr = Arc::clone(&state.backup_manager);
    let bid = backup_id.to_string();
    let detail = tokio::task::spawn_blocking(move || mgr.get_backup(&bid))
        .await
        .map_err(|e| ApiError::internal(format!("Backup detail join error: {e}")))??;

    let Some(detail) = detail else {
        return Err(ApiError::not_found_detail("Backup not found"));
    };

    Ok(CompactJson(BackupDetailResponse {
        meta: strip_signature(detail.meta),
        archive_size_bytes: detail.archive_size_bytes,
        file_count: detail.file_count,
        workspace_stats: detail.workspace_stats,
    }))
}

async fn export_backup_route(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<Response> {
    let backup_id = params.require("backup_id")?;
    if !is_valid_backup_id(backup_id) {
        return Err(ApiError::not_found_detail("Backup not found"));
    }
    let archive = state.backup_manager.archive_path(backup_id)?;
    if !archive.is_file() {
        return Err(ApiError::not_found_detail("Backup not found"));
    }
    let bytes = fs::read(&archive).map_err(QwenPawError::from)?;
    let filename = format!("{backup_id}.tar.gz");
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Backup Import (.tar.gz + .zip support, conflict token retry)
// ---------------------------------------------------------------------------

fn cleanup_stale_uploads(backup_dir: &Path) {
    if !backup_dir.is_dir() {
        return;
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now_secs.saturating_sub(UPLOAD_TMP_MAX_AGE_SECS);
    if let Ok(rd) = fs::read_dir(backup_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.ends_with(TMP_UPLOAD_SUFFIX)
                || name.ends_with(TMP_TRUST_LEGACY_SUFFIX)
                || name.ends_with(TMP_TRUST_FOREIGN_SUFFIX)
                || name.ends_with(".tmp")
            {
                if let Ok(meta) = fs::metadata(&p) {
                    if let Ok(modified) = meta.modified() {
                        let m_secs = modified
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(now_secs);
                        if m_secs < cutoff {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }
}

fn upload_suffix_for_trust(trust_mode: Option<&str>) -> Result<&'static str, ApiError> {
    match trust_mode {
        None => Ok(TMP_UPLOAD_SUFFIX),
        Some("legacy") => Ok(TMP_TRUST_LEGACY_SUFFIX),
        Some("foreign") => Ok(TMP_TRUST_FOREIGN_SUFFIX),
        Some(other) => Err(ApiError::bad_request(format!(
            "Invalid trust_mode: '{other}'"
        ))),
    }
}

fn parse_pending_token(backup_dir: &Path, token: &str) -> ApiResult<(PathBuf, Option<String>)> {
    if token.is_empty() || token.contains('/') || token.contains('\\') || token.contains("..") {
        return Err(ApiError::bad_request("Invalid or expired pending_token"));
    }
    let canon_dir = normalize_resolved_path(
        fs::canonicalize(backup_dir)
            .map_err(|_| ApiError::bad_request("Invalid or expired pending_token"))?,
    );
    let candidate = backup_dir.join(token);
    let canon_file = normalize_resolved_path(
        fs::canonicalize(&candidate)
            .map_err(|_| ApiError::bad_request("Invalid or expired pending_token"))?,
    );
    if canon_file.parent() != Some(canon_dir.as_path()) || !canon_file.is_file() {
        return Err(ApiError::bad_request("Invalid or expired pending_token"));
    }

    let trust_mode = if token.ends_with(TMP_TRUST_LEGACY_SUFFIX) {
        Some("legacy".to_string())
    } else if token.ends_with(TMP_TRUST_FOREIGN_SUFFIX) {
        Some("foreign".to_string())
    } else if token.ends_with(TMP_UPLOAD_SUFFIX) {
        None
    } else {
        return Err(ApiError::bad_request("Invalid or expired pending_token"));
    };

    Ok((canon_file, trust_mode))
}

/// Write a POSIX ustar `.tar.gz` archive from `(rel_path, bytes)` entries so
/// uploaded `.zip` backups integrate natively with `qwenpaw-storage::BackupManager`.
fn write_tar_gz_from_entries(
    dest: &Path,
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let file = File::create(dest).map_err(|e| format!("create archive error: {e}"))?;
    let mut encoder = GzEncoder::new(file, Compression::default());
    for (name, data) in entries {
        append_ustar_entry(&mut encoder, name, data)
            .map_err(|e| format!("tar encode error for '{name}': {e}"))?;
    }
    // Two 512-byte zero blocks terminate a tar stream.
    encoder
        .write_all(&[0u8; 1024])
        .map_err(|e| format!("tar trailer error: {e}"))?;
    let mut file = encoder
        .finish()
        .map_err(|e| format!("gzip finish error: {e}"))?;
    file.flush().map_err(|e| format!("flush error: {e}"))?;
    Ok(())
}

fn append_ustar_entry<W: Write>(writer: &mut W, name: &str, data: &[u8]) -> std::io::Result<()> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    if name_bytes.len() <= 100 {
        header[..name_bytes.len()].copy_from_slice(name_bytes);
    } else if let Some((prefix, leaf)) = split_ustar_path(name) {
        let lb = leaf.as_bytes();
        let pb = prefix.as_bytes();
        header[..lb.len()].copy_from_slice(lb);
        header[345..345 + pb.len()].copy_from_slice(pb);
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "tar path exceeds 255 bytes",
        ));
    }
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_oct = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(chk_oct.as_bytes());

    writer.write_all(&header)?;
    writer.write_all(data)?;
    let rem = data.len() % 512;
    if rem != 0 {
        let pad = [0u8; 512];
        writer.write_all(&pad[..512 - rem])?;
    }
    Ok(())
}

fn split_ustar_path(path: &str) -> Option<(String, String)> {
    for (idx, ch) in path.char_indices() {
        if ch == '/' && idx > 0 && idx <= 155 && path.len() - idx - 1 <= 100 {
            return Some((path[..idx].to_string(), path[idx + 1..].to_string()));
        }
    }
    None
}

fn finalize_backup_import(
    state: &AppState,
    archive_path: &Path,
    overwrite: bool,
    trust_mode: Option<&str>,
) -> Result<BackupMeta, Response> {
    let raw = fs::read(archive_path)
        .map_err(|e| ApiError::internal(format!("Failed reading upload: {e}")).into_response())?;

    // Convert ZIP uploads into `.tar.gz` so BackupManager handles both seamlessly.
    let tar_gz_tmp = if raw.starts_with(b"PK\x03\x04") {
        let entries =
            extract_zip_to_map(&raw).map_err(|e| ApiError::bad_request(e).into_response())?;
        let converted = state
            .backup_dir
            .join(format!(".zip-import-{}.tar.gz", Uuid::new_v4().simple()));
        write_tar_gz_from_entries(&converted, &entries)
            .map_err(|e| ApiError::bad_request(e).into_response())?;
        Some(converted)
    } else {
        None
    };

    let inspect_path = tar_gz_tmp.as_deref().unwrap_or(archive_path);
    let signing_key = ensure_signing_key(state);
    let verify_key = if trust_mode.is_some() {
        None
    } else {
        Some(signing_key.as_slice())
    };
    let meta = match state.backup_manager.verify_backup(inspect_path, verify_key) {
        Ok(mut m) => {
            if trust_mode.is_some() {
                m.accepted_via_trust = Some(true);
            }
            m
        }
        Err(QwenPawError::BackupValidation(msg)) => {
            if let Some(ref tmp) = tar_gz_tmp {
                let _ = fs::remove_file(tmp);
            }
            let code = if msg.contains("backup_legacy_unsigned") {
                "backup_legacy_unsigned"
            } else if msg.contains("backup_signature_mismatch") {
                "backup_signature_mismatch"
            } else {
                "backup_validation_error"
            };
            return Err(compact_json_response(
                StatusCode::BAD_REQUEST,
                &json!({
                    "detail": { "code": code, "message": msg }
                }),
            ));
        }
        Err(e) => {
            if let Some(ref tmp) = tar_gz_tmp {
                let _ = fs::remove_file(tmp);
            }
            return Err(ApiError::bad_request(e.to_string()).into_response());
        }
    };

    let dest = state
        .backup_manager
        .archive_path(&meta.id)
        .map_err(|e| ApiError::bad_request(e.to_string()).into_response())?;
    if dest.exists() && !overwrite {
        if let Some(ref tmp) = tar_gz_tmp {
            let _ = fs::remove_file(tmp);
        }
        let existing_meta = state
            .backup_manager
            .get_backup(&meta.id)
            .ok()
            .flatten()
            .map(|d| strip_signature(d.meta))
            .unwrap_or_else(|| strip_signature(meta.clone()));
        let token = archive_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": "backup_conflict",
                "existing": existing_meta,
                "pending_token": token,
            }),
        ));
    }

    if let Some(tmp) = tar_gz_tmp {
        fs::rename(&tmp, &dest).map_err(|e| {
            ApiError::internal(format!("Failed saving archive: {e}")).into_response()
        })?;
    } else {
        fs::copy(archive_path, &dest).map_err(|e| {
            ApiError::internal(format!("Failed saving archive: {e}")).into_response()
        })?;
    }

    let sidecar = state.backup_dir.join(format!("{}.meta.json", meta.id));
    if let Ok(bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = fs::write(sidecar, bytes);
    }

    Ok(strip_signature(meta))
}

async fn import_backup_route(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> ApiResult<Response> {
    fs::create_dir_all(&state.backup_dir).map_err(QwenPawError::from)?;
    cleanup_stale_uploads(&state.backup_dir);

    let mut file_bytes: Option<Vec<u8>> = None;
    let mut content_type: Option<String> = None;
    let mut pending_token: Option<String> = None;
    let mut trust_mode: Option<String> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid multipart payload: {e}")))?
    {
        match field.name() {
            Some("file") => {
                content_type = field.content_type().map(str::to_string);
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("Failed reading file: {e}")))?;
                file_bytes = Some(data.to_vec());
            }
            Some("pending_token") => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("Invalid pending_token: {e}")))?;
                if !text.trim().is_empty() {
                    pending_token = Some(text.trim().to_string());
                }
            }
            Some("trust_mode") => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("Invalid trust_mode: {e}")))?;
                if !text.trim().is_empty() {
                    trust_mode = Some(text.trim().to_string());
                }
            }
            _ => {}
        }
    }

    if let Some(token) = pending_token {
        let (tmp_path, token_trust) = parse_pending_token(&state.backup_dir, &token)?;
        let res = finalize_backup_import(&state, &tmp_path, true, token_trust.as_deref());
        let _ = fs::remove_file(&tmp_path);
        return match res {
            Ok(meta) => Ok(compact_json_response(StatusCode::OK, &meta)),
            Err(resp) => Ok(resp),
        };
    }

    let bytes = file_bytes.ok_or_else(|| ApiError::bad_request("file is required"))?;
    if let Some(ref ct) = content_type {
        let ct_lower = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            ct_lower.as_str(),
            "" | "application/zip"
                | "application/x-zip-compressed"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/octet-stream"
        ) {
            return Err(ApiError::bad_request(format!(
                "Expected a zip file, got content-type: {ct}"
            )));
        }
    }

    let suffix = upload_suffix_for_trust(trust_mode.as_deref())?;
    let tmp_name = format!("upload-{}{}", Uuid::new_v4().simple(), suffix);
    let tmp_path = state.backup_dir.join(tmp_name);
    fs::write(&tmp_path, &bytes).map_err(QwenPawError::from)?;

    match finalize_backup_import(&state, &tmp_path, false, trust_mode.as_deref()) {
        Ok(meta) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(compact_json_response(StatusCode::OK, &meta))
        }
        Err(resp) => {
            if resp.status() != StatusCode::CONFLICT {
                let _ = fs::remove_file(&tmp_path);
            }
            Ok(resp)
        }
    }
}

// ---------------------------------------------------------------------------
// Backup Restore
// ---------------------------------------------------------------------------

fn is_sqlite_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        })
}

fn is_sqlite_sidecar(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.ends_with("-wal") || name.ends_with("-shm"))
}

fn copy_dir_recursive(src: &Path, dst: &Path, scratch_dir: &Path) -> qwenpaw_types::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target, scratch_dir)?;
        } else if p.is_file() {
            if is_sqlite_sidecar(&p) {
                continue;
            }
            if is_sqlite_file(&p) {
                let bytes = fs::read(&p)?;
                restore_entry_bytes(&target, scratch_dir, &bytes)?;
            } else {
                fs::copy(&p, &target)?;
            }
        }
    }
    Ok(())
}

async fn restore_backup(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<Response> {
    let backup_id = params.require("backup_id")?;
    if !is_valid_backup_id(backup_id) {
        return Err(ApiError::not_found_detail("Backup not found"));
    }
    let req: RestoreBackupRequest = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw,
        }])
    })?;

    if has_active_backup_job(&state).await {
        return Err(ApiError::conflict(
            "A backup or restore operation is already in progress",
        ));
    }

    let archive = state.backup_manager.archive_path(backup_id)?;
    if !archive.is_file() {
        return Err(ApiError::not_found_detail("Backup not found"));
    }

    state.restore_in_progress.store(true, Ordering::Release);
    let result = execute_restore_inner(&state, backup_id, &archive, &req).await;
    state.restore_in_progress.store(false, Ordering::Release);
    result
}

async fn execute_restore_inner(
    state: &AppState,
    _backup_id: &str,
    archive: &Path,
    req: &RestoreBackupRequest,
) -> ApiResult<Response> {
    let stage_dir = state
        .backup_dir
        .join(format!(".restore-stage-{}", Uuid::new_v4().simple()));
    let signing_key = ensure_signing_key(state);
    let allow_untrusted = req.trust_mode.is_some();
    let mgr = Arc::clone(&state.backup_manager);
    let archive_owned = archive.to_path_buf();
    let stage_clone = stage_dir.clone();
    let key_opt = if allow_untrusted {
        None
    } else {
        Some(signing_key)
    };

    let summary_res = tokio::task::spawn_blocking(move || {
        mgr.restore_backup(
            &archive_owned,
            &stage_clone,
            key_opt.as_deref(),
            allow_untrusted,
        )
    })
    .await
    .map_err(|e| ApiError::internal(format!("Restore join error: {e}")))?;

    let summary = match summary_res {
        Ok(s) => s,
        Err(QwenPawError::BackupValidation(msg)) => {
            let _ = fs::remove_dir_all(&stage_dir);
            let code = if msg.contains("backup_legacy_unsigned") {
                "backup_legacy_unsigned"
            } else if msg.contains("backup_signature_mismatch") {
                "backup_signature_mismatch"
            } else {
                "backup_validation_error"
            };
            return Ok(compact_json_response(
                StatusCode::BAD_REQUEST,
                &json!({"detail": {"code": code, "message": msg}}),
            ));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(ApiError::from(e));
        }
    };

    let mut preserved_local_keys: Vec<String> = Vec::new();
    let staged_cfg_path = stage_dir.join("config.json");
    let archive_has_global_config = staged_cfg_path.is_file();

    if req.include_global_config && archive_has_global_config {
        let preserve_flag = req
            .preserve_local_protected_config
            .unwrap_or(summary.meta.accepted_via_trust == Some(true) || allow_untrusted);

        let target_cfg_path = state.working_dir.join("config.json");
        let current_cfg: Value = fs::read_to_string(&target_cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));
        let mut incoming_cfg: Value = fs::read_to_string(&staged_cfg_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({}));

        if let Some(inc_obj) = incoming_cfg.as_object_mut() {
            if preserve_flag {
                for key in LOCAL_PROTECTED_CONFIG_KEYS {
                    if let Some(cur_val) = current_cfg.get(*key) {
                        inc_obj.insert((*key).to_string(), cur_val.clone());
                    } else {
                        inc_obj.remove(*key);
                    }
                    preserved_local_keys.push((*key).to_string());
                }
            }
            if req.mode == "custom" {
                if let Some(cur_profiles) = current_cfg
                    .get("agents")
                    .and_then(|a| a.get("profiles"))
                    .and_then(Value::as_object)
                {
                    let mut merged_profiles = cur_profiles.clone();
                    if req.include_agents {
                        if let Some(bak_profiles) = inc_obj
                            .get("agents")
                            .and_then(|a| a.get("profiles"))
                            .and_then(Value::as_object)
                        {
                            for aid in &req.agent_ids {
                                if let Some(v) = bak_profiles.get(aid) {
                                    merged_profiles.insert(aid.clone(), v.clone());
                                }
                            }
                        }
                    }
                    if let Some(Value::Object(agents_obj)) = inc_obj.get_mut("agents") {
                        agents_obj.insert("profiles".to_string(), Value::Object(merged_profiles));
                    }
                }
            }
        }
        let bytes = serde_json::to_vec_pretty(&incoming_cfg)
            .map_err(|e| ApiError::internal(format!("Config serialize error: {e}")))?;
        fs::write(&target_cfg_path, bytes).map_err(QwenPawError::from)?;
    }

    if req.include_skill_pool && stage_dir.join("skill_pool").is_dir() {
        let dst = state.working_dir.join("skill_pool");
        if let Err(err) = copy_dir_recursive(&stage_dir.join("skill_pool"), &dst, &stage_dir) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(ApiError::from(err));
        }
    }

    if req.include_secrets && stage_dir.join("secrets").is_dir() {
        if let Err(err) =
            copy_dir_recursive(&stage_dir.join("secrets"), &state.secret_dir, &stage_dir)
        {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(ApiError::from(err));
        }
    }

    if req.include_agents && stage_dir.join("workspaces").is_dir() {
        let ws_stage = stage_dir.join("workspaces");
        let base_ws_dir = req
            .default_workspace_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| state.working_dir.join("workspaces"));

        if let Ok(rd) = fs::read_dir(&ws_stage) {
            for entry in rd.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let aid = entry.file_name().to_string_lossy().into_owned();
                if !req.agent_ids.is_empty() && !req.agent_ids.contains(&aid) {
                    continue;
                }
                let dst = base_ws_dir.join(&aid);
                if let Err(err) = copy_dir_recursive(&entry.path(), &dst, &stage_dir) {
                    let _ = fs::remove_dir_all(&stage_dir);
                    return Err(ApiError::from(err));
                }
                let _ = state.multi_agent_manager.reload_agent(&aid).await;
            }
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);

    Ok(compact_json_response(
        StatusCode::OK,
        &json!({
            "ok": true,
            "preserved_local_keys": preserved_local_keys,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::tempdir;

    #[test]
    fn copy_dir_recursive_restores_open_sqlite_db_online() {
        let tmp = tempdir().unwrap();
        let src_dir = tmp.path().join("stage");
        let dst_dir = tmp.path().join("target");
        let scratch = tmp.path().join("scratch");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        fs::create_dir_all(&scratch).unwrap();

        // Prepare staged backup DB with restored row.
        let src_db = src_dir.join("transcripts.db");
        {
            let conn = Connection::open(&src_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO items (id, val) VALUES (1, 'from-backup');",
            )
            .unwrap();
        }
        fs::write(src_dir.join("transcripts.db-wal"), b"stale-wal-ignored").unwrap();
        fs::write(src_dir.join("notes.txt"), b"hello").unwrap();

        // Open target DB in WAL mode and keep connection alive during restore.
        let dst_db = dst_dir.join("transcripts.db");
        let live_conn = Connection::open(&dst_db).unwrap();
        live_conn
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO items (id, val) VALUES (1, 'old-live');",
            )
            .unwrap();

        copy_dir_recursive(&src_dir, &dst_dir, &scratch).unwrap();

        let restored_val: String = live_conn
            .query_row("SELECT val FROM items WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(restored_val, "from-backup");
        assert_eq!(
            fs::read_to_string(dst_dir.join("notes.txt")).unwrap(),
            "hello"
        );
    }
}
