//! System, health, version, doctor, shared-runtime, and console-frontend routes.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use qwenpaw_agent::QWENPAW_VERSION;
use qwenpaw_types::constants::EnvVarLoader;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::JsonBody;
use crate::json::CompactJson;
use crate::state::{AppState, RuntimeClientEntry};
use crate::static_spa::safe_resolve_static_file;

const PROFILE_PROBE_HEADER: &str = "x-qwenpaw-profile-probe";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/version", get(get_version))
        .route("/doctor/runtime", get(get_doctor_runtime))
        .route("/healthz", get(get_healthz))
        .route("/runtime/connect", post(runtime_connect))
        .route("/runtime/clients", get(runtime_clients))
        .route("/runtime/shutdown", post(runtime_shutdown))
        .route("/console/frontend", get(console_frontend_manifest))
        .route(
            "/console/frontend/assets/{build}/{*resource}",
            get(console_frontend_asset),
        )
}

#[derive(Serialize)]
struct VersionResponse {
    version: &'static str,
}

fn normcase_path_bytes(path: &Path) -> Vec<u8> {
    let raw = path.to_string_lossy();
    if cfg!(windows) {
        raw.to_ascii_lowercase().replace('/', "\\").into_bytes()
    } else {
        raw.into_owned().into_bytes()
    }
}

fn verify_profile_probe(probe: &str, working_dir: &Path, secret_dir: &Path) -> Option<String> {
    let (nonce, digest) = probe.split_once('.')?;
    if nonce.len() != 32
        || digest.len() != 64
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(normcase_path_bytes(working_dir));
    hasher.update(b"\0");
    hasher.update(normcase_path_bytes(secret_dir));
    let expected = hex::encode(hasher.finalize());
    if bool::from(expected.as_bytes().ct_eq(digest.as_bytes())) {
        Some(nonce.to_string())
    } else {
        None
    }
}

async fn get_version(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut resp = CompactJson(VersionResponse {
        version: QWENPAW_VERSION,
    })
    .into_response();

    if let Some(probe) = headers
        .get(PROFILE_PROBE_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(reply) = verify_profile_probe(probe, &state.working_dir, &state.secret_dir) {
            if let Ok(hv) = HeaderValue::from_str(&reply) {
                resp.headers_mut()
                    .insert(HeaderName::from_static(PROFILE_PROBE_HEADER), hv);
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
        }
    }
    resp
}

#[derive(Serialize)]
struct DoctorRuntimeResponse {
    python_executable: String,
    python_environment: String,
}

async fn get_doctor_runtime() -> CompactJson<DoctorRuntimeResponse> {
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "qwenpaw".to_string());
    let venv = EnvVarLoader::get_str("VIRTUAL_ENV", "");
    let env_summary = if !venv.is_empty() {
        format!("venv (sys.prefix={venv})")
    } else {
        "rust-native (pure-rust)".to_string()
    };
    CompactJson(DoctorRuntimeResponse {
        python_executable: exe,
        python_environment: env_summary,
    })
}

#[derive(Serialize)]
struct HealthzOkResponse {
    status: &'static str,
    agents_loaded: Vec<String>,
    uptime_seconds: f64,
}

#[derive(Serialize)]
struct HealthzStartingResponse {
    status: &'static str,
    detail: &'static str,
}

async fn get_healthz(State(state): State<Arc<AppState>>) -> Response {
    if !state.startup_ready.load(Ordering::Acquire) {
        return crate::json::compact_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &HealthzStartingResponse {
                status: "starting",
                detail: "Background startup in progress",
            },
        );
    }
    let agents_loaded = state.agents_loaded().await;
    let uptime_seconds = state.uptime_seconds();
    CompactJson(HealthzOkResponse {
        status: "ok",
        agents_loaded,
        uptime_seconds,
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// Shared runtime control (`/api/runtime/*`)
// ---------------------------------------------------------------------------

pub(super) fn authenticate_runtime_with(
    runtime_id: &str,
    runtime_mode: &str,
    expected_token: &str,
    supplied_token: &str,
    should_exit: bool,
) -> ApiResult<()> {
    let valid = runtime_id.is_empty()
        && runtime_mode == "shared"
        && !expected_token.is_empty()
        && supplied_token.is_ascii()
        && expected_token.len() == supplied_token.len()
        && bool::from(expected_token.as_bytes().ct_eq(supplied_token.as_bytes()));

    if !valid {
        return Err(ApiError::not_found());
    }
    if should_exit {
        return Err(ApiError::service_unavailable("Backend unavailable"));
    }
    Ok(())
}

fn authenticate_runtime(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    let runtime_id = EnvVarLoader::get_str("QWENPAW_RUNTIME_ID", "");
    let runtime_mode = EnvVarLoader::get_str("QWENPAW_RUNTIME_MODE", "");
    let expected = EnvVarLoader::get_str("QWENPAW_RUNTIME_CONTROL_TOKEN", "");
    let supplied = headers
        .get("x-qwenpaw-control-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    authenticate_runtime_with(
        &runtime_id,
        &runtime_mode,
        &expected,
        supplied,
        state.should_exit.load(Ordering::Acquire),
    )
}

#[derive(Debug, Deserialize)]
struct ClientConnectionRequest {
    #[serde(default = "default_client_name")]
    client: String,
    #[serde(default)]
    installation: String,
    #[serde(default)]
    control_port: Option<u16>,
    #[serde(default)]
    control_token: String,
}

fn default_client_name() -> String {
    "client".to_string()
}

fn validate_client_connection(req: &ClientConnectionRequest) -> ApiResult<()> {
    let mut errors = Vec::new();
    if req.client.is_empty() || req.client.chars().count() > 64 {
        errors.push(ValidationErrorItem {
            error_type: "string_too_short".to_string(),
            loc: vec![Value::String("body".into()), Value::String("client".into())],
            msg: "String should have 1 to 64 characters".to_string(),
            input: Value::String(req.client.clone()),
        });
    }
    if req.installation.chars().count() > 4096 {
        errors.push(ValidationErrorItem {
            error_type: "string_too_long".to_string(),
            loc: vec![
                Value::String("body".into()),
                Value::String("installation".into()),
            ],
            msg: "String should have at most 4096 characters".to_string(),
            input: Value::String(req.installation.clone()),
        });
    }
    if let Some(port) = req.control_port {
        if port == 0 {
            errors.push(ValidationErrorItem {
                error_type: "greater_than_equal".to_string(),
                loc: vec![
                    Value::String("body".into()),
                    Value::String("control_port".into()),
                ],
                msg: "Input should be greater than or equal to 1".to_string(),
                input: json!(port),
            });
        }
    }
    if req.control_token.chars().count() > 256 {
        errors.push(ValidationErrorItem {
            error_type: "string_too_long".to_string(),
            loc: vec![
                Value::String("body".into()),
                Value::String("control_token".into()),
            ],
            msg: "String should have at most 256 characters".to_string(),
            input: Value::String(req.control_token.clone()),
        });
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::validation(errors))
    }
}

struct RuntimeClientCleanup {
    state: Arc<AppState>,
    client_id: String,
}

impl Drop for RuntimeClientCleanup {
    fn drop(&mut self) {
        let state = Arc::clone(&self.state);
        let cid = self.client_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                state.runtime_clients.write().await.remove(&cid);
            });
        }
    }
}

async fn runtime_connect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonBody(conn): JsonBody<ClientConnectionRequest>,
) -> ApiResult<Response> {
    authenticate_runtime(&state, &headers)?;
    validate_client_connection(&conn)?;

    let client_id = Uuid::new_v4().simple().to_string();
    {
        let mut guard = state.runtime_clients.write().await;
        guard.insert(
            client_id.clone(),
            RuntimeClientEntry {
                client_id: client_id.clone(),
                client: conn.client,
                installation: conn.installation,
                control_port: conn.control_port,
                control_token: conn.control_token,
            },
        );
    }

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(16);
    let task_state = Arc::clone(&state);
    let task_cid = client_id.clone();
    tokio::spawn(async move {
        let _cleanup = RuntimeClientCleanup {
            state: Arc::clone(&task_state),
            client_id: task_cid,
        };
        while !task_state.should_exit.load(Ordering::Acquire) {
            if tx
                .send(Ok(SseEvent::default().comment("connected")))
                .await
                .is_err()
            {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = task_state.shutdown_notify.notified() => break,
            }
        }
    });

    let sse = Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default());
    let mut resp = sse.into_response();
    let hdrs = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&state.runtime_instance_id) {
        hdrs.insert(HeaderName::from_static("x-qwenpaw-instance"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&client_id) {
        hdrs.insert(HeaderName::from_static("x-qwenpaw-client"), hv);
    }
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Serialize)]
struct RuntimeClientSummary {
    client: String,
    installation: String,
}

#[derive(Serialize)]
struct RuntimeClientsResponse {
    other_clients: usize,
    clients: Vec<RuntimeClientSummary>,
}

async fn runtime_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<CompactJson<RuntimeClientsResponse>> {
    authenticate_runtime(&state, &headers)?;
    let caller_id = headers
        .get("x-qwenpaw-client")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let guard = state.runtime_clients.read().await;
    let mut keys: Vec<&String> = guard.keys().filter(|k| k.as_str() != caller_id).collect();
    keys.sort();
    let clients: Vec<RuntimeClientSummary> = keys
        .into_iter()
        .filter_map(|k| guard.get(k))
        .map(|entry| RuntimeClientSummary {
            client: entry.client.clone(),
            installation: entry.installation.clone(),
        })
        .collect();
    Ok(CompactJson(RuntimeClientsResponse {
        other_clients: clients.len(),
        clients,
    }))
}

#[derive(Serialize)]
struct RuntimeShutdownOk {
    ok: bool,
}

async fn runtime_shutdown(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    authenticate_runtime(&state, &headers)?;
    let caller_id = headers
        .get("x-qwenpaw-client")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let other_count = {
        let guard = state.runtime_clients.read().await;
        guard.keys().filter(|k| k.as_str() != caller_id).count()
    };
    if other_count > 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            json!({"code": "runtime_clients_connected", "count": other_count}),
        ));
    }
    state.should_exit.store(true, Ordering::Release);
    state.shutdown_notify.notify_waiters();
    Ok(CompactJson(RuntimeShutdownOk { ok: true }).into_response())
}

// ---------------------------------------------------------------------------
// Console frontend manifest & assets (`/api/console/frontend*`)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ConsoleManifestResponse {
    protocol: u64,
    build: String,
    runtime_version: &'static str,
}

fn extract_console_protocol(html_bytes: &[u8]) -> u64 {
    let text = String::from_utf8_lossy(html_bytes);
    const MARKER: &str = r#"name="qwenpaw-console-protocol""#;
    let Some(pos) = text.find(MARKER) else {
        return 0;
    };
    let tail = &text[pos + MARKER.len()..];
    let Some(content_pos) = tail.find(r#"content=""#) else {
        return 0;
    };
    let after = &tail[content_pos + r#"content=""#.len()..];
    let Some(end_quote) = after.find('"') else {
        return 0;
    };
    after[..end_quote].trim().parse::<u64>().unwrap_or(0)
}

fn read_console_manifest(console_dir: &Path) -> ApiResult<ConsoleManifestResponse> {
    let index_path = console_dir.join("index.html");
    let content = std::fs::read(&index_path).map_err(|_| ApiError::console_not_installed())?;
    let mut hasher = Sha256::new();
    hasher.update(&content);
    let build = hex::encode(hasher.finalize())[..24].to_string();
    Ok(ConsoleManifestResponse {
        protocol: extract_console_protocol(&content),
        build,
        runtime_version: QWENPAW_VERSION,
    })
}

async fn console_frontend_manifest(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<ConsoleManifestResponse>> {
    Ok(CompactJson(read_console_manifest(
        &state.console_static_dir,
    )?))
}

async fn console_frontend_asset(
    State(state): State<Arc<AppState>>,
    AxumPath((build, resource)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let manifest = read_console_manifest(&state.console_static_dir)?;
    if build != manifest.build {
        return Err(ApiError::conflict("Console was updated; reload the page"));
    }
    let Some(file_path) = safe_resolve_static_file(&state.console_static_dir, &resource) else {
        return Err(ApiError::not_found_detail("Console resource not found"));
    };
    let bytes = std::fs::read(&file_path)
        .map_err(|_| ApiError::not_found_detail("Console resource not found"))?;
    let mime = mime_guess::from_path(&file_path).first_or_octet_stream();
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}
