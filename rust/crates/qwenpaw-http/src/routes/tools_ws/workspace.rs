//! Workspace files, memory, language, audio/transcription, embedding test, running-config,
//! system-prompt-files, commands, checkpoints, git, project-directory, and file preview routes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn io_err(err: std::io::Error) -> ApiError {
    ApiError::internal(err.to_string())
}

use axum::body::Body;
use axum::extract::{Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use chrono::{DateTime, Utc};
use qwenpaw_agent::prompt::copy_workspace_md_files;
use qwenpaw_config::{AgentsRunningConfig, EmbeddingModelConfig};
use qwenpaw_sandbox::SpawnSpec;
use qwenpaw_security::{ensure_file_guard_paths, FilePathToolGuardian, ToolGuardian};
use qwenpaw_storage::{ChatRepository, CheckpointRepo};
use qwenpaw_tools::WorkspaceFileService;
use qwenpaw_types::constants::{
    expand_tilde, normalize_resolved_path, BUILTIN_QA_AGENT_ID, CODING_PROJECT_SUBDIR,
    SUPPORTED_AGENT_LANGUAGES,
};
use qwenpaw_types::current_home_dir;
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::skills::extract_zip_bytes_to_dir;
use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, PathParamMap, RequiredFields, ValidatedJson};
use crate::json::{compact_json_response, sse_from_mpsc, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

const DEFAULT_PAGE_SIZE: usize = 200;
const MAX_PAGE_SIZE: usize = 500;
const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;
const MAX_CHUNK_SIZE: usize = 1024 * 1024;
const CODE_FILE_MAX_BYTES: u64 = 5 * 1024 * 1024;
const BINARY_FILE_MAX_BYTES: u64 = 50 * 1024 * 1024;
const MAX_PROJECT_DIRS: usize = 10;

const SKIPPED_NAMES: &[&str] = &[
    ".git",
    "__pycache__",
    ".venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "aux", "con", "nul", "prn", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const TEXT_EXTENSIONS: &[&str] = &[
    "bash", "c", "cc", "cpp", "css", "csv", "go", "h", "htm", "html", "ini", "java", "js", "json",
    "jsx", "less", "log", "md", "mdx", "php", "py", "rb", "rs", "scss", "sh", "sql", "swift",
    "toml", "ts", "tsx", "txt", "xml", "yaml", "yml",
];

const IMAGE_EXTENSIONS: &[&str] = &["bmp", "gif", "ico", "jpeg", "jpg", "png", "svg", "webp"];

pub fn agent_and_api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/workspace/files", get(list_working_files))
        .route(
            "/workspace/files/{md_name}",
            get(read_working_file).put(write_working_file),
        )
        .route("/workspace/tree", get(list_workspace_tree))
        .route(
            "/workspace/file-metadata",
            get(read_workspace_file_metadata),
        )
        .route(
            "/workspace/file-content",
            get(read_workspace_file_content).put(write_workspace_file_content),
        )
        .route("/workspace/file-download", get(download_workspace_file))
        .route(
            "/workspace/html-file-uri",
            get(resolve_workspace_html_file_uri),
        )
        .route("/workspace/file-upload", post(upload_workspace_files))
        .route("/workspace/code-files", get(list_code_files))
        .route(
            "/workspace/binary-files/{*file_path}",
            get(read_binary_file),
        )
        .route(
            "/workspace/code-files/{*file_path}",
            get(read_code_file).put(write_code_file),
        )
        .route("/workspace/watch", get(watch_workspace_files))
        .route("/workspace/memory", get(list_memory_files))
        .route(
            "/workspace/memory/{*md_path}",
            get(read_memory_file).put(write_memory_file),
        )
        .route(
            "/workspace/language",
            get(get_agent_language).put(put_agent_language),
        )
        .route(
            "/workspace/audio-mode",
            get(get_audio_mode).put(put_audio_mode),
        )
        .route(
            "/workspace/transcription-provider-type",
            get(get_transcription_provider_type).put(put_transcription_provider_type),
        )
        .route(
            "/workspace/local-whisper-status",
            get(get_local_whisper_status),
        )
        .route(
            "/workspace/local-whisper-install",
            post(install_local_whisper),
        )
        .route(
            "/workspace/transcription-providers",
            get(get_transcription_providers),
        )
        .route(
            "/workspace/transcription-provider",
            put(put_transcription_provider),
        )
        .route(
            "/workspace/transcription-model",
            get(get_transcription_model).put(put_transcription_model),
        )
        .route("/workspace/transcribe", post(post_transcribe_audio))
        .route(
            "/workspace/embedding/test",
            post(test_embedding_configuration),
        )
        .route(
            "/workspace/running-config",
            get(get_agents_running_config).put(put_agents_running_config),
        )
        .route(
            "/workspace/system-prompt-files",
            get(get_system_prompt_files).put(put_system_prompt_files),
        )
        .route("/workspace/commands/available", get(get_available_commands))
        .route("/workspace/checkpoints/status", get(checkpoint_status))
        .route("/workspace/checkpoints/auto", patch(set_checkpoint_auto))
        .route("/workspace/checkpoints/graph", get(checkpoint_graph))
        .route("/workspace/checkpoints/snapshot", post(create_checkpoint))
        .route(
            "/workspace/checkpoints/restore/preview",
            post(preview_checkpoint_restore),
        )
        .route(
            "/workspace/checkpoints/restore",
            post(apply_checkpoint_restore),
        )
        .route(
            "/workspace/checkpoints/gc/preview",
            post(preview_checkpoint_gc),
        )
        .route("/workspace/checkpoints/gc", post(apply_checkpoint_gc))
        .route(
            "/workspace/checkpoints/gc/settings",
            get(get_checkpoint_gc_settings).patch(update_checkpoint_gc_settings),
        )
        .route("/workspace/checkpoints", delete(reset_checkpoints))
}

pub fn api_only_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/files/preview/{*filepath}",
            get(preview_file).head(preview_file),
        )
        .route("/workspace/git/status", get(git_status))
        .route("/workspace/git/branches", get(list_branches))
        .route("/workspace/git/checkout", post(checkout_branch))
        .route("/workspace/git/diff", get(get_diff))
        .route("/workspace/git/stage", post(stage_files))
        .route("/workspace/git/unstage", post(unstage_files))
        .route("/workspace/git/commit", post(commit_changes))
        .route("/workspace/git/discard", post(discard_changes))
        .route("/workspace/git/commit-diff", get(get_commit_diff))
        .route("/workspace/git/revert", post(revert_commit))
        .route("/workspace/git/log", get(get_log))
        .route(
            "/workspace/project-directory/dirs",
            get(get_project_dirs)
                .put(set_project_dirs)
                .delete(clear_project_dirs),
        )
        .route(
            "/workspace/project-directory",
            get(get_project).put(set_project),
        )
        .route("/workspace/project-directory/create", post(create_project))
        .route("/workspace/project-directory/clone", post(clone_project))
        .route(
            "/workspace/project-directory/import-local",
            post(import_local),
        )
        .route("/workspace/project-directory/upload-zip", post(upload_zip))
        .route("/workspace/project-directory/browse-dirs", get(browse_dirs))
        .route(
            "/workspace/project-directory/browse-dirs/create",
            post(create_browsed_directory),
        )
        .route("/workspace/project-directory/list", get(list_projects))
}

// ---------------------------------------------------------------------------
// Workspace Files & Safe Path Resolution
// ---------------------------------------------------------------------------

fn resolve_workspace_rel_path(
    root: &Path,
    api_path: &str,
    allow_root: bool,
    portable: bool,
) -> ApiResult<PathBuf> {
    if api_path.len() > 4096 {
        return Err(ApiError::bad_request("Path is too long"));
    }
    if api_path.contains('\\') {
        return Err(ApiError::bad_request("Path must use POSIX separators"));
    }
    if api_path.starts_with('/') {
        return Err(ApiError::bad_request("Absolute paths are not allowed"));
    }
    if api_path.len() >= 2 && api_path.as_bytes()[1] == b':' {
        return Err(ApiError::bad_request(
            "Drive-prefixed paths are not allowed",
        ));
    }
    if api_path.is_empty() {
        if !allow_root {
            return Err(ApiError::bad_request("Path cannot be empty"));
        }
        return Ok(normalize_resolved_path(
            root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
        ));
    }
    let mut rel = PathBuf::new();
    for seg in api_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
            return Err(ApiError::bad_request("Path contains an invalid segment"));
        }
        if portable && (seg.ends_with(' ') || seg.ends_with('.')) {
            return Err(ApiError::bad_request(
                "Path segments cannot end with a space or dot",
            ));
        }
        let stem = seg.split('.').next().unwrap_or("").to_ascii_lowercase();
        if portable && WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
            return Err(ApiError::bad_request("Path uses a reserved Windows name"));
        }
        rel.push(seg);
    }
    let can_root =
        normalize_resolved_path(root.canonicalize().unwrap_or_else(|_| root.to_path_buf()));
    let joined = can_root.join(&rel);
    if joined.exists() {
        let can_target = normalize_resolved_path(joined.canonicalize().map_err(io_err)?);
        if !can_target.starts_with(&can_root) {
            return Err(ApiError::bad_request("Path resolves outside the workspace"));
        }
        return Ok(can_target);
    }
    let mut cur = joined.parent();
    while let Some(anc) = cur {
        if anc.exists() {
            let can_anc = normalize_resolved_path(anc.canonicalize().map_err(io_err)?);
            if !can_anc.starts_with(&can_root) {
                return Err(ApiError::bad_request("Path resolves outside the workspace"));
            }
            break;
        }
        cur = anc.parent();
    }
    Ok(joined)
}

fn format_sys_time(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339()
}

fn file_etag_from_meta(meta: &fs::Metadata) -> String {
    let ns = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("W/\"{ns}-{}\"", meta.len())
}

fn preview_kind_for(path: &Path, is_dir: bool) -> &'static str {
    if is_dir {
        return "directory";
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if IMAGE_EXTENSIONS.contains(&ext.as_str()) {
        return "image";
    }
    if ext == "pdf" {
        return "pdf";
    }
    if ext == "csv" {
        return "csv";
    }
    if ext.is_empty() || TEXT_EXTENSIONS.contains(&ext.as_str()) {
        return "text";
    }
    "binary"
}

fn resolve_agent_primary_project_dir(ws: &qwenpaw_agent::Workspace) -> PathBuf {
    let cfg = ws.config_snapshot();
    if let Some(ref pd) = cfg.project_dir {
        let p = PathBuf::from(pd);
        if p.is_dir() {
            return p;
        }
    }
    for item in &cfg.project_dirs {
        if let Some(s) = item.get("path").and_then(Value::as_str) {
            let p = PathBuf::from(s);
            if p.is_dir() {
                return p;
            }
        }
    }
    ws.workspace_dir.clone()
}

fn resolve_files_root(ws: &qwenpaw_agent::Workspace, root: &str) -> ApiResult<PathBuf> {
    if root == "workspace" {
        return Ok(ws.workspace_dir.clone());
    }
    if root == "project" {
        return Ok(resolve_agent_primary_project_dir(ws));
    }
    if let Some(raw_path) = root.strip_prefix("project:") {
        let cand = raw_path.trim();
        if cand.is_empty() {
            return Err(ApiError::bad_request("root path is empty"));
        }
        let cand_can = PathBuf::from(cand)
            .canonicalize()
            .ok()
            .map(normalize_resolved_path);
        let cfg = ws.config_snapshot();
        for item in &cfg.project_dirs {
            if let Some(s) = item.get("path").and_then(Value::as_str) {
                let p_can = PathBuf::from(s)
                    .canonicalize()
                    .ok()
                    .map(normalize_resolved_path);
                if p_can.is_some() && p_can == cand_can {
                    return Ok(PathBuf::from(s));
                }
            }
        }
        return Err(ApiError::forbidden("Not a bound project directory"));
    }
    Err(ApiError::bad_request(
        "root must be project, project:<path> or workspace",
    ))
}

// ---------------------------------------------------------------------------
// /workspace/files* & /workspace/memory*
// ---------------------------------------------------------------------------

async fn list_working_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<qwenpaw_tools::MdFileInfo>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    let files = svc.list_md_files().map_err(ApiError::from)?;
    Ok(CompactJson(files))
}

#[derive(Debug, Serialize, Deserialize)]
struct MdFileContent {
    content: String,
}

async fn read_working_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<MdFileContent>> {
    let md_name = params.require("md_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    let content = svc.read_md_file(md_name).map_err(ApiError::from)?;
    Ok(CompactJson(MdFileContent { content }))
}

async fn write_working_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<MdFileContent>,
) -> ApiResult<CompactJson<Value>> {
    let md_name = params.require("md_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    svc.write_md_file(md_name, &body.content)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "written": true })))
}

#[derive(Debug, Default, Deserialize)]
struct MemoryQuery {
    #[serde(default)]
    section: Option<String>,
}

async fn list_memory_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<MemoryQuery>,
) -> ApiResult<CompactJson<Vec<qwenpaw_tools::MdFileInfo>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    let mut files = svc.list_memory_files().map_err(ApiError::from)?;
    if let Some(ref sec) = query.section {
        let sub_dir = ws.workspace_dir.join("memory").join(sec);
        if sub_dir.is_dir() {
            files.retain(|f| f.path.contains(&format!("memory/{sec}/")));
        } else if sec == "daily" {
            files.retain(|f| !f.filename.contains("digest"));
        } else if sec == "digest" {
            files.retain(|f| f.filename.contains("digest"));
        }
    }
    Ok(CompactJson(files))
}

async fn read_memory_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(query): Query<MemoryQuery>,
) -> ApiResult<CompactJson<MdFileContent>> {
    let md_path = params.require("md_path")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let rel = match query.section.as_deref() {
        Some(sec) if !md_path.starts_with(&format!("{sec}/")) => {
            let candidate = ws.workspace_dir.join("memory").join(sec).join(md_path);
            if candidate.is_file() {
                format!("memory/{sec}/{md_path}")
            } else {
                format!("memory/{md_path}")
            }
        }
        _ => format!("memory/{md_path}"),
    };
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    let content = svc.read_file_content(&rel).map_err(ApiError::from)?;
    Ok(CompactJson(MdFileContent { content }))
}

async fn write_memory_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(query): Query<MemoryQuery>,
    JsonBody(body): JsonBody<MdFileContent>,
) -> ApiResult<CompactJson<Value>> {
    let md_path = params.require("md_path")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let rel = match query.section.as_deref() {
        Some(sec) if !md_path.starts_with(&format!("{sec}/")) => {
            format!("memory/{sec}/{md_path}")
        }
        _ => format!("memory/{md_path}"),
    };
    let svc = WorkspaceFileService::new(&ws.workspace_dir);
    svc.write_file_content(&rel, &body.content)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "written": true })))
}

// ---------------------------------------------------------------------------
// Unified Workspace Tree / Content / Upload / Watch
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct TreeQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "default_project_root")]
    root: String,
    #[serde(default = "default_page_limit")]
    limit: usize,
}

fn default_project_root() -> String {
    "project".to_string()
}

fn default_page_limit() -> usize {
    DEFAULT_PAGE_SIZE
}

fn encode_cursor(offset: usize) -> String {
    let payload = json!({"offset": offset}).to_string();
    base64url_encode_bytes(payload.as_bytes())
}

fn decode_cursor(cursor: Option<&str>) -> ApiResult<usize> {
    let Some(c) = cursor else {
        return Ok(0);
    };
    let bytes = base64url_decode_bytes(c)
        .ok_or_else(|| ApiError::bad_request("Invalid directory cursor"))?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::bad_request("Invalid directory cursor"))?;
    let off = v
        .get("offset")
        .and_then(Value::as_u64)
        .ok_or_else(|| ApiError::bad_request("Invalid directory cursor"))?;
    Ok(off as usize)
}

fn base64url_encode_bytes(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn base64url_decode_bytes(input: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    };
    let clean: Vec<u8> = input.bytes().filter(|&b| b != b'=').collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk.len() >= 3 {
            let v2 = val(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk.len() == 4 {
                let v3 = val(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Some(out)
}

async fn list_workspace_tree(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<TreeQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let dir = resolve_workspace_rel_path(&files_root, &query.path, true, false)?;
    if !dir.is_dir() {
        return Err(ApiError::not_found_detail("Directory not found"));
    }
    let offset = decode_cursor(query.cursor.as_deref())?;
    let page_size = query.limit.clamp(1, MAX_PAGE_SIZE);

    let mut entries = Vec::new();
    let rd = fs::read_dir(&dir).map_err(io_err)?;
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || SKIPPED_NAMES.contains(&name.as_str()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(item.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_dir = meta.is_dir();
        let rel = if query.path.is_empty() {
            name.clone()
        } else {
            format!("{}/{name}", query.path.trim_end_matches('/'))
        };
        let modified_at = meta
            .modified()
            .map(format_sys_time)
            .unwrap_or_else(|_| Utc::now().to_rfc3339());
        entries.push((
            !is_dir,
            name.to_lowercase(),
            name.clone(),
            json!({
                "kind": if is_dir { "directory" } else { "file" },
                "modified_at": modified_at,
                "name": name,
                "path": rel,
                "preview_kind": preview_kind_for(&item.path(), is_dir),
                "size": if is_dir { Value::Null } else { json!(meta.len()) },
            }),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let total = entries.len();
    let page: Vec<Value> = entries
        .into_iter()
        .skip(offset)
        .take(page_size)
        .map(|(_, _, _, v)| v)
        .collect();
    let next_offset = offset + page.len();
    let has_more = next_offset < total;
    Ok(CompactJson(json!({
        "directory": query.path,
        "entries": page,
        "has_more": has_more,
        "next_cursor": if has_more { json!(encode_cursor(next_offset)) } else { Value::Null },
    })))
}

#[derive(Debug, Deserialize)]
struct FileRootPathQuery {
    path: String,
    #[serde(default = "default_project_root")]
    root: String,
}

async fn read_workspace_file_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<FileRootPathQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let target = resolve_workspace_rel_path(&files_root, &query.path, false, false)?;
    let meta = fs::metadata(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if !meta.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let modified_at = meta
        .modified()
        .map(format_sys_time)
        .unwrap_or_else(|_| Utc::now().to_rfc3339());
    Ok(CompactJson(json!({
        "etag": file_etag_from_meta(&meta),
        "modified_at": modified_at,
        "path": query.path,
        "preview_kind": preview_kind_for(&target, false),
        "size": meta.len(),
    })))
}

#[derive(Debug, Deserialize)]
struct ReadContentQuery {
    path: String,
    #[serde(default = "default_project_root")]
    root: String,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_chunk_limit")]
    limit: usize,
}

fn default_chunk_limit() -> usize {
    DEFAULT_CHUNK_SIZE
}

async fn read_workspace_file_content(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<ReadContentQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let target = resolve_workspace_rel_path(&files_root, &query.path, false, false)?;
    let meta = fs::metadata(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if !meta.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let all_bytes = fs::read(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if query.offset > all_bytes.len() {
        return Err(ApiError::with_message(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "Offset is outside the file",
        ));
    }
    let chunk_limit = query.limit.clamp(1, MAX_CHUNK_SIZE);
    let mut start = query.offset;
    while start < all_bytes.len() && start > 0 && (all_bytes[start] & 0xC0) == 0x80 {
        start += 1;
    }
    let mut end = (start + chunk_limit).min(all_bytes.len());
    while end < all_bytes.len() && (all_bytes[end] & 0xC0) == 0x80 {
        end += 1;
    }
    let slice = &all_bytes[start..end];
    let content = String::from_utf8_lossy(slice).into_owned();
    Ok(CompactJson(json!({
        "content": content,
        "encoding": "utf-8",
        "eof": end >= all_bytes.len(),
        "etag": file_etag_from_meta(&meta),
        "limit": slice.len(),
        "next_offset": end,
        "offset": start,
        "path": query.path,
        "truncated": end < all_bytes.len(),
    })))
}

async fn write_workspace_file_content(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<FileRootPathQuery>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let Some(content) = body.get("content").and_then(Value::as_str) else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_type".to_string(),
            loc: vec![json!("body"), json!("content")],
            msg: "content must be a string".to_string(),
            input: body.get("content").cloned().unwrap_or(Value::Null),
        }]));
    };
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let target = resolve_workspace_rel_path(&files_root, &query.path, false, true)?;
    if let Some(if_match) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        if !target.exists() {
            return Err(ApiError::conflict("File changed on disk"));
        }
        let meta = fs::metadata(&target).map_err(io_err)?;
        if file_etag_from_meta(&meta) != if_match {
            return Err(ApiError::conflict("File changed on disk"));
        }
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(io_err)?;
    }
    fs::write(&target, content.as_bytes()).map_err(io_err)?;
    let meta = fs::metadata(&target).map_err(io_err)?;
    Ok(CompactJson(json!({
        "etag": file_etag_from_meta(&meta),
        "path": query.path,
        "size": meta.len(),
    })))
}

async fn download_workspace_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<FileRootPathQuery>,
) -> ApiResult<Response> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let target = resolve_workspace_rel_path(&files_root, &query.path, false, false)?;
    let meta = fs::metadata(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if !meta.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let bytes = fs::read(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    let mime = mime_guess::from_path(&target)
        .first_or_octet_stream()
        .to_string();
    let filename = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download")
        .replace('"', "");
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&mime) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&file_etag_from_meta(&meta)) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    Ok(resp)
}

async fn resolve_workspace_html_file_uri(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<FileRootPathQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let files_root = resolve_files_root(&ws, &query.root)?;
    let target = resolve_workspace_rel_path(&files_root, &query.path, false, false)?;
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext != "html" && ext != "htm" {
        return Err(ApiError::bad_request("Path must reference an HTML file"));
    }
    if !target.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let target = normalize_resolved_path(target);
    let uri = url::Url::from_file_path(&target)
        .map(|u| u.to_string())
        .unwrap_or_else(|()| {
            format!(
                "file:///{}",
                target
                    .to_string_lossy()
                    .replace('\\', "/")
                    .trim_start_matches('/')
            )
        });
    Ok(CompactJson(json!({ "uri": uri })))
}

#[derive(Debug, Default, Deserialize)]
struct UploadFilesQuery {
    #[serde(default)]
    path: String,
    #[serde(default = "default_project_root")]
    root: String,
    #[serde(default)]
    conflict: Option<String>,
}

async fn upload_workspace_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<UploadFilesQuery>,
    mut multipart: Multipart,
) -> Result<CompactJson<Value>, Response> {
    if let Some(ref c) = query.conflict {
        if !matches!(c.as_str(), "overwrite" | "skip" | "rename") {
            return Err(
                ApiError::bad_request("conflict must be overwrite, skip, or rename")
                    .into_response(),
            );
        }
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    let files_root_raw =
        resolve_files_root(&ws, &query.root).map_err(IntoResponse::into_response)?;
    let files_root = normalize_resolved_path(
        files_root_raw
            .canonicalize()
            .unwrap_or_else(|_| files_root_raw.clone()),
    );
    let dir = resolve_workspace_rel_path(&files_root, &query.path, true, false)
        .map_err(IntoResponse::into_response)?;
    if !dir.is_dir() {
        return Err(ApiError::not_found_detail("Upload directory not found").into_response());
    }

    let mut uploads: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()).into_response())?
    {
        if let Some(fname) = field.file_name().map(str::to_string) {
            if fname.contains('/') || fname.contains('\\') {
                return Err(
                    ApiError::bad_request("Upload filename must not contain a path")
                        .into_response(),
                );
            }
            let data = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(e.to_string()).into_response())?;
            uploads.push((fname, data.to_vec()));
        }
    }

    let mut conflicts = Vec::new();
    let mut seen = HashSet::new();
    for (fname, _) in &uploads {
        let target = resolve_workspace_rel_path(&dir, fname, false, true)
            .map_err(IntoResponse::into_response)?;
        let low = fname.to_lowercase();
        if target.exists() || !seen.insert(low) {
            conflicts.push(fname.clone());
        }
    }
    if !conflicts.is_empty() && query.conflict.is_none() {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({"detail": {"code": "upload_conflict", "files": conflicts}}),
        ));
    }

    let mut results = Vec::new();
    for (fname, data) in uploads {
        let mut target = dir.join(&fname);
        if target.exists() {
            match query.conflict.as_deref() {
                Some("overwrite") => {}
                Some("skip") => {
                    let rel = target
                        .strip_prefix(&files_root)
                        .unwrap_or(&target)
                        .to_string_lossy()
                        .replace('\\', "/");
                    results.push(json!({"name": fname, "path": rel, "status": "skipped"}));
                    continue;
                }
                Some("rename") => {
                    let stem = target
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&fname)
                        .to_string();
                    let ext = target
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| format!(".{e}"))
                        .unwrap_or_default();
                    for idx in 1..10_000 {
                        let cand = dir.join(format!("{stem} ({idx}){ext}"));
                        if !cand.exists() {
                            target = cand;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        fs::write(&target, &data).map_err(|e| ApiError::internal(e.to_string()).into_response())?;
        let rel = target
            .strip_prefix(&files_root)
            .unwrap_or(&target)
            .to_string_lossy()
            .replace('\\', "/");
        results.push(json!({
            "name": fname,
            "path": rel,
            "size": data.len(),
            "status": "uploaded",
        }));
    }
    Ok(CompactJson(json!({ "files": results })))
}

fn collect_code_files(root: &Path, dir: &Path, out: &mut Vec<Value>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || SKIPPED_NAMES.contains(&name.as_str()) {
            continue;
        }
        if p.is_dir() {
            collect_code_files(root, &p, out);
        } else if p.is_file() {
            if let Ok(meta) = p.metadata() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                let modified = meta
                    .modified()
                    .map(format_sys_time)
                    .unwrap_or_else(|_| Utc::now().to_rfc3339());
                out.push(json!({
                    "filename": rel,
                    "path": rel,
                    "size": meta.len(),
                    "modified_time": modified,
                }));
            }
        }
    }
}

async fn list_code_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let project_dir = resolve_agent_primary_project_dir(&ws);
    let mut out = Vec::new();
    collect_code_files(&project_dir, &project_dir, &mut out);
    Ok(CompactJson(out))
}

async fn read_binary_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<Response> {
    let file_path = params.require("file_path")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let project_dir = resolve_agent_primary_project_dir(&ws);
    let target = resolve_workspace_rel_path(&project_dir, file_path, false, false)?;
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "pdf" => "application/pdf",
        "csv" => "text/csv",
        _ => {
            return Err(ApiError::with_message(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("Preview not supported for .{ext} files"),
            ))
        }
    };
    let meta = fs::metadata(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if meta.len() > BINARY_FILE_MAX_BYTES {
        return Err(ApiError::with_message(
            StatusCode::PAYLOAD_TOO_LARGE,
            "File too large for preview",
        ));
    }
    let bytes = fs::read(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    if let Ok(hv) = HeaderValue::from_str(&meta.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
    }
    Ok(resp)
}

async fn read_code_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<Response> {
    let file_path = params.require("file_path")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let project_dir = resolve_agent_primary_project_dir(&ws);
    let target = resolve_workspace_rel_path(&project_dir, file_path, false, false)?;
    let meta = fs::metadata(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    if !meta.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let etag = file_etag_from_meta(&meta);
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(etag.as_str())
    {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        if let Ok(hv) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert(header::ETAG, hv);
        }
        return Ok(resp);
    }
    if meta.len() > CODE_FILE_MAX_BYTES {
        return Err(ApiError::with_message(
            StatusCode::PAYLOAD_TOO_LARGE,
            "File too large to open in editor",
        ));
    }
    let raw = fs::read(&target).map_err(|_| ApiError::not_found_detail("File not found"))?;
    let content = String::from_utf8_lossy(&raw).into_owned();
    let mut resp = compact_json_response(
        StatusCode::OK,
        &json!({ "path": file_path, "content": content }),
    );
    if let Ok(hv) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    Ok(resp)
}

async fn write_code_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let file_path = params.require("file_path")?;
    let Some(content) = body.get("content").and_then(Value::as_str) else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_type".to_string(),
            loc: vec![json!("body"), json!("content")],
            msg: "content must be a string".to_string(),
            input: body.get("content").cloned().unwrap_or(Value::Null),
        }]));
    };
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let project_dir = resolve_agent_primary_project_dir(&ws);
    let target = resolve_workspace_rel_path(&project_dir, file_path, false, false)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(io_err)?;
    }
    fs::write(&target, content.as_bytes()).map_err(io_err)?;
    let size = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
    Ok(CompactJson(json!({ "path": file_path, "size": size })))
}

#[derive(Debug, Default, Deserialize)]
struct WatchQuery {
    #[serde(default = "default_project_root")]
    root: String,
}

fn snapshot_watch_dir(root: &Path, dir: &Path, map: &mut BTreeMap<String, (u64, u128)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || SKIPPED_NAMES.contains(&name.as_str()) {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            snapshot_watch_dir(root, &p, map);
        } else if let Ok(meta) = p.metadata() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            map.insert(rel, (meta.len(), mtime_ns));
        }
    }
}

async fn watch_workspace_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<WatchQuery>,
) -> ApiResult<Sse<ReceiverStream<Result<SseEvent, Infallible>>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let watch_dir = resolve_files_root(&ws, &query.root)?;
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(32);
    tokio::spawn(async move {
        if tx
            .send(Ok(SseEvent::default().data(r#"{"type":"connected"}"#)))
            .await
            .is_err()
        {
            return;
        }
        let mut prev = BTreeMap::new();
        snapshot_watch_dir(&watch_dir, &watch_dir, &mut prev);
        let mut last_emit = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let mut next = BTreeMap::new();
            snapshot_watch_dir(&watch_dir, &watch_dir, &mut next);
            let mut events = Vec::new();
            for (path, sig) in &next {
                match prev.get(path) {
                    None => events.push(json!({"change": "added", "path": path})),
                    Some(old) if old != sig => {
                        events.push(json!({"change": "modified", "path": path}))
                    }
                    _ => {}
                }
            }
            for path in prev.keys() {
                if !next.contains_key(path) {
                    events.push(json!({"change": "deleted", "path": path}));
                }
            }
            prev = next;
            if !events.is_empty() {
                let payload = json!({"type": "file_change", "events": events}).to_string();
                if tx
                    .send(Ok(SseEvent::default().data(payload)))
                    .await
                    .is_err()
                {
                    break;
                }
                last_emit = Instant::now();
            } else if last_emit.elapsed() >= Duration::from_secs(30) {
                if tx
                    .send(Ok(SseEvent::default().comment("heartbeat")))
                    .await
                    .is_err()
                {
                    break;
                }
                last_emit = Instant::now();
            }
        }
    });
    Ok(sse_from_mpsc(rx))
}

// ---------------------------------------------------------------------------
// Language, Audio/Transcription, Embedding Test, Running Config, Prompt Files
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct AgentLanguageResponse {
    language: String,
    agent_id: String,
}

#[derive(Debug, Serialize)]
struct AgentLanguageUpdateResponse {
    language: String,
    copied_files: Vec<String>,
    agent_id: String,
}

async fn get_agent_language(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<AgentLanguageResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    Ok(CompactJson(AgentLanguageResponse {
        language: cfg.language,
        agent_id: ws.agent_id.clone(),
    }))
}

async fn put_agent_language(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<AgentLanguageUpdateResponse>> {
    let lang = body
        .get("language")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !SUPPORTED_AGENT_LANGUAGES.contains(&lang.as_str()) {
        return Err(ApiError::bad_request(format!(
            "Invalid language '{lang}'. Must be one of: {}",
            SUPPORTED_AGENT_LANGUAGES.join(", ")
        )));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let (old_lang, template_id) = {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        let old = guard.language.clone();
        guard.language = lang.clone();
        let tid = guard
            .template_id
            .clone()
            .or_else(|| (ws.agent_id == BUILTIN_QA_AGENT_ID).then(|| "qa".to_string()));
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
        (old, tid)
    };
    let copied_files = if old_lang != lang {
        copy_workspace_md_files(&lang, &ws.workspace_dir, template_id.as_deref(), false)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(CompactJson(AgentLanguageUpdateResponse {
        language: lang,
        copied_files,
        agent_id: ws.agent_id.clone(),
    }))
}

async fn get_audio_mode(State(state): State<Arc<AppState>>) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config().unwrap_or_default();
    Ok(CompactJson(json!({ "audio_mode": cfg.agents.audio_mode })))
}

async fn put_audio_mode(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let mode = body
        .get("audio_mode")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if mode != "auto" && mode != "native" {
        return Err(ApiError::bad_request(format!(
            "Invalid audio_mode '{mode}'. Must be one of: auto, native"
        )));
    }
    let mut cfg = state.config_store.load_config().unwrap_or_default();
    cfg.agents.audio_mode = mode.clone();
    state
        .config_store
        .save_config(&cfg)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "audio_mode": mode })))
}

async fn get_transcription_provider_type(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config().unwrap_or_default();
    Ok(CompactJson(json!({
        "transcription_provider_type": cfg.agents.transcription_provider_type
    })))
}

async fn put_transcription_provider_type(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let pt = body
        .get("transcription_provider_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !matches!(pt.as_str(), "disabled" | "whisper_api" | "local_whisper") {
        return Err(ApiError::bad_request(format!(
            "Invalid transcription_provider_type '{pt}'. Must be one of: disabled, local_whisper, whisper_api"
        )));
    }
    let mut cfg = state.config_store.load_config().unwrap_or_default();
    cfg.agents.transcription_provider_type = pt.clone();
    state
        .config_store
        .save_config(&cfg)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "transcription_provider_type": pt })))
}

async fn get_local_whisper_status() -> CompactJson<Value> {
    CompactJson(json!({
        "available": false,
        "installed": false,
        "installing": false,
        "ffmpeg_available": false,
        "error": Value::Null,
    }))
}

async fn install_local_whisper() -> Response {
    compact_json_response(
        StatusCode::ACCEPTED,
        &json!({
            "available": false,
            "installed": false,
            "installing": false,
            "ffmpeg_available": false,
            "error": "Local Whisper plugin is not bundled in standalone runtime",
        }),
    )
}

async fn get_transcription_providers(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config().unwrap_or_default();
    let list: Vec<Value> = state
        .provider_manager
        .list_provider_info()
        .into_iter()
        .filter(|p| !p.api_key.is_empty() || p.is_local)
        .map(|p| json!({ "id": p.id, "name": p.name }))
        .collect();
    Ok(CompactJson(json!({
        "providers": list,
        "configured_provider_id": cfg.agents.transcription_provider_id,
    })))
}

async fn put_transcription_provider(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let pid = body
        .get("provider_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut cfg = state.config_store.load_config().unwrap_or_default();
    cfg.agents.transcription_provider_id = pid.clone();
    state
        .config_store
        .save_config(&cfg)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "provider_id": pid })))
}

async fn get_transcription_model(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config().unwrap_or_default();
    Ok(CompactJson(json!({
        "transcription_model": cfg.agents.transcription_model
    })))
}

async fn put_transcription_model(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let model = body
        .get("transcription_model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut cfg = state.config_store.load_config().unwrap_or_default();
    cfg.agents.transcription_model = model.clone();
    state
        .config_store
        .save_config(&cfg)
        .map_err(ApiError::from)?;
    Ok(CompactJson(json!({ "transcription_model": model })))
}

async fn post_transcribe_audio(
    State(state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config().unwrap_or_default();
    let pt = cfg.agents.transcription_provider_type.as_str();
    if pt == "disabled" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            json!({
                "code": "TRANSCRIPTION_DISABLED",
                "message": "Transcription is disabled. Configure a transcription provider in Settings.",
            }),
        ));
    }
    if pt == "local_whisper" {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "code": "TRANSCRIPTION_UNAVAILABLE",
                "message": "Local Whisper is preparing or unavailable.",
            }),
        ));
    }

    let mut filename = "audio.webm".to_string();
    let mut bytes = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?
    {
        if field.name() == Some("file") || field.file_name().is_some() {
            if let Some(fnm) = field.file_name() {
                filename = fnm.to_string();
            }
            bytes = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(e.to_string()))?
                .to_vec();
            break;
        }
    }
    let ext = Path::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_else(|| ".webm".to_string());
    if !matches!(
        ext.as_str(),
        ".webm" | ".mp4" | ".m4a" | ".wav" | ".mp3" | ".ogg" | ".flac"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            json!({
                "code": "UNSUPPORTED_FILE_TYPE",
                "message": format!("Unsupported file type: {ext}."),
            }),
        ));
    }

    let pid = if cfg.agents.transcription_provider_id.is_empty() {
        "openai"
    } else {
        cfg.agents.transcription_provider_id.as_str()
    };
    let Some(provider) = state.provider_manager.get_provider_with_secret(pid) else {
        return Err(ApiError::internal(
            "Transcription failed. Check provider configuration.",
        ));
    };
    let model = if cfg.agents.transcription_model.is_empty() {
        "whisper-1"
    } else {
        cfg.agents.transcription_model.as_str()
    };
    let boundary = format!("----qwenpaw-boundary-{}", uuid::Uuid::new_v4().simple());
    let mut form_body = Vec::new();
    form_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n"
        )
        .as_bytes(),
    );
    let safe_fname = filename.replace('"', "");
    form_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    form_body.extend_from_slice(&bytes);
    form_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let url = format!(
        "{}/audio/transcriptions",
        provider.base_url.trim_end_matches('/')
    );
    let mut req = state
        .http_client
        .post(&url)
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(form_body);
    if !provider.api_key.is_empty() {
        req = req.bearer_auth(&provider.api_key);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| ApiError::internal("Transcription failed. Check provider configuration."))?;
    if !resp.status().is_success() {
        return Err(ApiError::internal(
            "Transcription failed. Check provider configuration.",
        ));
    }
    let val: Value = resp
        .json()
        .await
        .map_err(|_| ApiError::internal("Transcription failed. Check provider configuration."))?;
    let text = val
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(CompactJson(json!({ "text": text })))
}

async fn test_embedding_configuration(
    State(state): State<Arc<AppState>>,
    JsonBody(cfg): JsonBody<EmbeddingModelConfig>,
) -> ApiResult<CompactJson<Value>> {
    let started = Instant::now();
    let base = cfg.base_url.trim_end_matches('/');
    let mut msg;
    let mut actual_dims: Option<usize> = None;
    let mut success = false;
    if base.is_empty() || cfg.model_name.trim().is_empty() {
        msg = "base_url and model_name are required".to_string();
    } else {
        let url = format!("{base}/embeddings");
        let mut req = state.http_client.post(&url).json(&json!({
            "model": cfg.model_name,
            "input": "hello",
        }));
        if !cfg.api_key.is_empty() {
            req = req.bearer_auth(&cfg.api_key);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v
                        .get("data")
                        .and_then(Value::as_array)
                        .and_then(|d| d.first())
                        .and_then(|item| item.get("embedding"))
                        .and_then(Value::as_array)
                    {
                        actual_dims = Some(arr.len());
                        success = arr.len() == cfg.dimensions || cfg.dimensions == 0;
                        msg = if success {
                            "Embedding connection successful".to_string()
                        } else {
                            format!(
                                "Dimension mismatch: expected {}, got {}",
                                cfg.dimensions,
                                arr.len()
                            )
                        };
                    } else {
                        msg = "Invalid embedding response".to_string();
                    }
                } else {
                    msg = "Invalid JSON response".to_string();
                }
            }
            Ok(resp) => {
                msg = format!("HTTP {}", resp.status());
            }
            Err(e) => {
                msg = e.to_string();
            }
        }
    }
    if !cfg.api_key.is_empty() {
        msg = msg.replace(&cfg.api_key, "***");
    }
    Ok(CompactJson(json!({
        "success": success,
        "configured_dimensions": cfg.dimensions,
        "actual_dimensions": actual_dims,
        "latency_ms": started.elapsed().as_millis() as u64,
        "message": msg,
    })))
}

async fn get_agents_running_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<AgentsRunningConfig>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let mut running = cfg.running;
    running.approval_level = Some(cfg.approval_level);
    Ok(CompactJson(running))
}

async fn put_agents_running_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(mut running_config): JsonBody<AgentsRunningConfig>,
) -> ApiResult<CompactJson<AgentsRunningConfig>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    running_config.memory_manager_backend =
        running_config.memory_manager_backend.trim().to_lowercase();
    let approval_out = {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        if let Some(ref level) = running_config.approval_level {
            guard.approval_level = level.clone();
        }
        running_config.approval_level = None;
        guard.running = running_config.clone();
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
        guard.approval_level.clone()
    };
    running_config.approval_level = Some(approval_out);
    Ok(CompactJson(running_config))
}

async fn get_system_prompt_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<String>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(ws.get_system_prompt_files()))
}

async fn put_system_prompt_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(files): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Vec<String>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated = ws.set_system_prompt_files(files).map_err(ApiError::from)?;
    Ok(CompactJson(updated))
}

async fn get_available_commands(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<qwenpaw_agent::AvailableCommandsResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let commands = ws.get_available_commands().await;
    Ok(CompactJson(qwenpaw_agent::AvailableCommandsResponse {
        commands,
    }))
}

// ---------------------------------------------------------------------------
// File Preview (/api/files/preview/{*filepath})
// ---------------------------------------------------------------------------

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(windows, test))]
fn normalize_preview_windows_drive_prefix(normalized: String) -> String {
    if normalized.len() >= 4
        && (normalized.starts_with('/') || normalized.starts_with('\\'))
        && normalized.as_bytes()[1].is_ascii_alphabetic()
        && normalized.as_bytes()[2] == b':'
        && matches!(normalized.as_bytes()[3], b'/' | b'\\')
    {
        normalized[1..].to_string()
    } else {
        normalized
    }
}

async fn preview_file(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(filepath): axum::extract::Path<String>,
) -> Response {
    let normalized = percent_decode_path(&filepath);

    #[cfg(windows)]
    let normalized = normalize_preview_windows_drive_prefix(normalized);

    let home_raw = current_home_dir();
    let raw_path = expand_tilde(&normalized, home_raw.as_deref());
    let abs_path = if raw_path.is_absolute()
        || (cfg!(windows) && (normalized.starts_with('/') || normalized.starts_with('\\')))
    {
        raw_path
    } else {
        PathBuf::from(format!("/{normalized}"))
    };

    let Ok(resolved) = abs_path.canonicalize().map(normalize_resolved_path) else {
        return ApiError::not_found_detail("Not found").into_response();
    };

    let fg = state
        .config_store
        .load_config()
        .map(|c| c.security.file_guard)
        .unwrap_or_default();
    let mut sensitive = fg.sensitive_files;
    let sec_canon = normalize_resolved_path(
        state
            .secret_dir
            .canonicalize()
            .unwrap_or_else(|_| state.secret_dir.clone()),
    );
    let sec_str = format!(
        "{}/",
        sec_canon.to_string_lossy().trim_end_matches(['/', '\\'])
    );
    if !sensitive.iter().any(|s| s == &sec_str) {
        sensitive.push(sec_str);
    }
    if let Some(ref home) = home_raw {
        for secret_name in [".copaw.secret", ".qwenpaw.secret"] {
            let compat_dir = normalize_resolved_path(
                home.join(secret_name)
                    .canonicalize()
                    .unwrap_or_else(|_| home.join(secret_name)),
            );
            let compat_str = format!(
                "{}/",
                compat_dir.to_string_lossy().trim_end_matches(['/', '\\'])
            );
            if !sensitive.iter().any(|s| s == &compat_str) {
                sensitive.push(compat_str);
            }
        }
    }
    let mut guardian = FilePathToolGuardian::with_exact_sensitive_paths(Vec::<String>::new())
        .with_workspace_root(&state.working_dir);
    guardian.set_sensitive_files(ensure_file_guard_paths(sensitive));
    let guard_params = BTreeMap::from([(
        "file_path".to_string(),
        Value::String(resolved.to_string_lossy().into_owned()),
    )]);
    if !guardian.guard("read_file", &guard_params).is_empty() {
        return ApiError::forbidden("SENSITIVE_FILE_BLOCKED").into_response();
    }
    if !fg.allow_preview_outside_workspace {
        let allowed_root = normalize_resolved_path(
            state
                .working_dir
                .canonicalize()
                .unwrap_or_else(|_| state.working_dir.clone()),
        );
        if !resolved.starts_with(&allowed_root) {
            return ApiError::forbidden("OUTSIDE_WORKSPACE").into_response();
        }
    }
    if !resolved.is_file() {
        return ApiError::not_found_detail("Not found").into_response();
    }
    let Ok(bytes) = fs::read(&resolved) else {
        return ApiError::internal("Permission denied").into_response();
    };
    let mime = mime_guess::from_path(&resolved)
        .first_or_octet_stream()
        .to_string();
    let filename = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("preview")
        .replace('"', "");
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&mime) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("inline; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert(header::EXPIRES, HeaderValue::from_static("0"));
    resp
}

// ---------------------------------------------------------------------------
// Git Integration (/api/workspace/git/* via ProcessSpawner)
// ---------------------------------------------------------------------------

async fn run_git(
    ws: &qwenpaw_agent::Workspace,
    cwd: &Path,
    args: &[&str],
) -> ApiResult<(i32, String)> {
    let mut full_args = vec!["-c".to_string(), "color.ui=false".to_string()];
    full_args.extend(args.iter().map(|s| (*s).to_string()));
    let spec = SpawnSpec::new("git", full_args)
        .with_cwd(cwd)
        .with_env("GIT_TERMINAL_PROMPT", "0")
        .with_timeout_ms(30_000);
    let res = ws
        .process_spawner
        .execute(spec)
        .await
        .map_err(ApiError::from)?;
    Ok((res.exit_code, res.stdout))
}

fn raise_if_not_git_repo(rc: i32, out: &str) -> ApiResult<()> {
    if rc != 0 && out.to_ascii_lowercase().contains("not a git repository") {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a git repository",
        ));
    }
    Ok(())
}

async fn resolve_git_branch(
    ws: &qwenpaw_agent::Workspace,
    cwd: &Path,
) -> ApiResult<(String, bool)> {
    let (rc, toplevel) = run_git(ws, cwd, &["rev-parse", "--show-toplevel"]).await?;
    if rc != 0 {
        return Ok((String::new(), true));
    }
    let is_own = PathBuf::from(toplevel.trim())
        .canonicalize()
        .ok()
        .map(normalize_resolved_path)
        == cwd.canonicalize().ok().map(normalize_resolved_path);
    if !is_own {
        return Ok((String::new(), true));
    }
    let (rc2, branch_out) = run_git(ws, cwd, &["rev-parse", "--abbrev-ref", "HEAD"]).await?;
    Ok((
        if rc2 == 0 {
            branch_out.trim().to_string()
        } else {
            "HEAD".to_string()
        },
        false,
    ))
}

async fn auto_init_git_repo(ws: &qwenpaw_agent::Workspace, cwd: &Path) -> ApiResult<String> {
    let (rc, _) = run_git(ws, cwd, &["init"]).await?;
    if rc != 0 {
        return Ok(String::new());
    }
    let gitignore = cwd.join(".gitignore");
    if !gitignore.exists() {
        let _ = fs::write(
            &gitignore,
            "__pycache__/\nnode_modules/\n.venv/\ncheckpoints/\n.checkpoints/\n",
        );
    }
    let _ = run_git(ws, cwd, &["add", "-A", "--ignore-errors"]).await;
    let _ = run_git(
        ws,
        cwd,
        &[
            "-c",
            "user.email=qwenpaw@localhost",
            "-c",
            "user.name=QwenPaw",
            "commit",
            "--allow-empty",
            "-m",
            "Initial commit",
        ],
    )
    .await;
    let (rc2, out2) = run_git(ws, cwd, &["rev-parse", "--abbrev-ref", "HEAD"]).await?;
    Ok(if rc2 == 0 {
        out2.trim().to_string()
    } else {
        "main".to_string()
    })
}

async fn git_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let (mut branch, needs_init) = resolve_git_branch(&ws, &cwd).await?;
    if needs_init {
        branch = auto_init_git_repo(&ws, &cwd).await?;
        if branch.is_empty() {
            return Ok(CompactJson(json!({
                "branch": "",
                "changes": [],
                "ahead": 0,
                "behind": 0,
            })));
        }
    }

    let (mut ahead, mut behind) = (0usize, 0usize);
    let (rc2, rev_out) = run_git(
        &ws,
        &cwd,
        &["rev-list", "--left-right", "--count", "@{u}...HEAD"],
    )
    .await?;
    if rc2 == 0 {
        let parts: Vec<&str> = rev_out.split_whitespace().collect();
        if parts.len() == 2 {
            behind = parts[0].parse().unwrap_or(0);
            ahead = parts[1].parse().unwrap_or(0);
        }
    }

    let (_, status_out) = run_git(
        &ws,
        &cwd,
        &[
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain",
            "--untracked-files=normal",
        ],
    )
    .await?;
    let changes = parse_git_porcelain_changes(&status_out);
    Ok(CompactJson(json!({
        "branch": branch,
        "changes": changes,
        "ahead": ahead,
        "behind": behind,
    })))
}

fn parse_git_porcelain_changes(status_out: &str) -> Vec<Value> {
    let mut changes = Vec::new();
    for line in status_out.lines() {
        if line.len() < 4 {
            continue;
        }
        let Some(raw_path) = line.get(3..) else {
            continue;
        };
        let xy = line.as_bytes();
        if !xy[0].is_ascii() || !xy[1].is_ascii() {
            continue;
        }
        let staged_ch = xy[0] as char;
        let unstaged_ch = xy[1] as char;
        let mut path = raw_path.trim();
        if let Some((_, rhs)) = path.split_once(" -> ") {
            path = rhs;
        }
        let path = path.trim_end_matches('/');
        if staged_ch != ' ' && staged_ch != '?' {
            changes.push(json!({"path": path, "status": staged_ch.to_string(), "staged": true}));
        }
        if unstaged_ch == '?' {
            changes.push(json!({"path": path, "status": "?", "staged": false}));
        } else if unstaged_ch != ' ' {
            changes.push(json!({"path": path, "status": unstaged_ch.to_string(), "staged": false}));
        }
    }
    changes
}

async fn list_branches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let (rc, out) = run_git(
        &ws,
        &cwd,
        &["branch", "-a", "--format=%(refname:short)|%(HEAD)"],
    )
    .await?;
    raise_if_not_git_repo(rc, &out)?;
    let mut branches = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '|');
        let name = parts.next().unwrap_or("").trim();
        let current = parts.next().is_some_and(|s| s.trim() == "*");
        let remote = name.starts_with("origin/") || name.starts_with("remotes/");
        branches.push(json!({"name": name, "current": current, "remote": remote}));
    }
    Ok(CompactJson(branches))
}

#[derive(Debug, Deserialize)]
struct CheckoutRequest {
    branch: String,
    #[serde(default)]
    create: bool,
}

async fn checkout_branch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<CheckoutRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let args: Vec<&str> = if body.create {
        vec!["checkout", "-b", &body.branch]
    } else {
        vec!["checkout", &body.branch]
    };
    let (rc, out) = run_git(&ws, &cwd, &args).await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(json!({ "branch": body.branch })))
}

#[derive(Debug, Default, Deserialize)]
struct GitDiffQuery {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    staged: bool,
    #[serde(default)]
    untracked: bool,
}

#[cfg(any(windows, test))]
fn synthesize_untracked_diff(target: &Path, rel_path: &str) -> String {
    let Ok(bytes) = fs::read(target) else {
        return String::new();
    };
    if bytes.is_empty() {
        return format!(
            "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\nindex 0000000..e69de29\n"
        );
    }
    if bytes.contains(&0) {
        return format!(
            "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\nBinary files /dev/null and b/{rel_path} differ\n"
        );
    }
    let text = String::from_utf8_lossy(&bytes);
    let has_trailing_nl = text.ends_with('\n');
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    let mut out = format!(
        "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel_path}\n@@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for line in lines {
        out.push('+');
        out.push_str(line.strip_suffix('\r').unwrap_or(line));
        out.push('\n');
    }
    if !has_trailing_nl {
        out.push_str("\\ No newline at end of file\n");
    }
    out
}

async fn get_diff(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<GitDiffQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    if let Some(ref p) = query.path {
        let target = resolve_workspace_rel_path(&cwd, p, false, false)?;
        if query.untracked {
            match run_git(&ws, &cwd, &["diff", "--no-index", "--", "/dev/null", p]).await {
                Ok((rc, out)) if rc == 0 || rc == 1 => {
                    return Ok(CompactJson(json!({ "diff": out })));
                }
                Ok(_) => {
                    #[cfg(windows)]
                    if target.is_file() {
                        return Ok(CompactJson(json!({
                            "diff": synthesize_untracked_diff(&target, p)
                        })));
                    }
                    #[cfg(not(windows))]
                    let _ = target;
                    return Ok(CompactJson(json!({ "diff": "" })));
                }
                Err(err) => {
                    #[cfg(windows)]
                    if target.is_file() {
                        return Ok(CompactJson(json!({
                            "diff": synthesize_untracked_diff(&target, p)
                        })));
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = target;
                        return Err(err);
                    }
                    #[cfg(windows)]
                    {
                        let _ = err;
                        return Ok(CompactJson(json!({ "diff": "" })));
                    }
                }
            }
        }
    }
    let mut args = vec!["diff"];
    if query.staged {
        args.push("--staged");
    }
    if let Some(ref p) = query.path {
        args.push("--");
        args.push(p);
    }
    let (rc, out) = run_git(&ws, &cwd, &args).await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(json!({ "diff": out })))
}

#[derive(Debug, Default, Deserialize)]
struct PathsRequest {
    #[serde(default)]
    paths: Vec<String>,
}

async fn stage_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<PathsRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let paths: Vec<String> = if body.paths.is_empty() {
        vec![".".to_string()]
    } else {
        body.paths
    };
    let mut args = vec!["add", "--"];
    for p in &paths {
        args.push(p.as_str());
    }
    let (rc, out) = run_git(&ws, &cwd, &args).await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(json!({ "staged": paths })))
}

async fn unstage_files(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<PathsRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let paths: Vec<String> = if body.paths.is_empty() {
        vec![".".to_string()]
    } else {
        body.paths
    };
    let mut args = vec!["restore", "--staged", "--"];
    for p in &paths {
        args.push(p.as_str());
    }
    let (rc, out) = run_git(&ws, &cwd, &args).await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(json!({ "unstaged": paths })))
}

#[derive(Debug, Deserialize)]
struct CommitRequest {
    message: String,
}

async fn commit_changes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<CommitRequest>,
) -> ApiResult<CompactJson<Value>> {
    let msg = body.message.trim();
    if msg.is_empty() {
        return Err(ApiError::bad_request("Commit message cannot be empty"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let (rc, out) = run_git(
        &ws,
        &cwd,
        &[
            "-c",
            "user.email=qwenpaw@localhost",
            "-c",
            "user.name=QwenPaw",
            "commit",
            "-m",
            msg,
        ],
    )
    .await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(
        json!({ "committed": true, "output": out.trim() }),
    ))
}

async fn discard_changes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<PathsRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let targets: Vec<String> = if body.paths.is_empty() {
        vec![".".to_string()]
    } else {
        body.paths
    };
    let mut r_args = vec!["restore", "--"];
    let mut c_args = vec!["clean", "-fd", "--"];
    for t in &targets {
        r_args.push(t.as_str());
        c_args.push(t.as_str());
    }
    let (rc_r, out_r) = run_git(&ws, &cwd, &r_args).await?;
    let (rc_c, out_c) = run_git(&ws, &cwd, &c_args).await?;
    if rc_r != 0 && rc_c != 0 {
        let msg = if !out_r.trim().is_empty() {
            out_r.trim().to_string()
        } else {
            out_c.trim().to_string()
        };
        if !msg.is_empty() {
            return Err(ApiError::bad_request(msg));
        }
    }
    Ok(CompactJson(json!({ "discarded": targets })))
}

#[derive(Debug, Deserialize)]
struct CommitHashQuery {
    commit_hash: String,
}

async fn get_commit_diff(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<CommitHashQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let (rc, out) = run_git(
        &ws,
        &cwd,
        &["show", "--stat", "--patch", &query.commit_hash],
    )
    .await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(
        json!({ "diff": out, "hash": query.commit_hash }),
    ))
}

#[derive(Debug, Deserialize)]
struct RevertRequest {
    commit_hash: String,
}

async fn revert_commit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<RevertRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let (rc, out) = run_git(
        &ws,
        &cwd,
        &[
            "-c",
            "user.email=qwenpaw@localhost",
            "-c",
            "user.name=QwenPaw",
            "revert",
            "--no-edit",
            &body.commit_hash,
        ],
    )
    .await?;
    if rc != 0 {
        return Err(ApiError::bad_request(out.trim()));
    }
    Ok(CompactJson(json!({
        "reverted": body.commit_hash,
        "output": out.trim(),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct GitLogQuery {
    #[serde(default = "default_git_log_limit")]
    limit: usize,
}

fn default_git_log_limit() -> usize {
    20
}

async fn get_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<GitLogQuery>,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cwd = resolve_agent_primary_project_dir(&ws);
    let n = format!("-{}", query.limit.clamp(1, 200));
    let (rc, out) = run_git(
        &ws,
        &cwd,
        &["log", &n, "--format=%H|%an|%ad|%s", "--date=short"],
    )
    .await?;
    raise_if_not_git_repo(rc, &out)?;
    let mut commits = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.splitn(4, '|').collect();
        if parts.len() == 4 {
            commits.push(json!({
                "hash": parts[0].chars().take(8).collect::<String>(),
                "author": parts[1],
                "date": parts[2],
                "message": parts[3],
            }));
        }
    }
    Ok(CompactJson(commits))
}

// ---------------------------------------------------------------------------
// Project Directory (/api/workspace/project-directory/*)
// ---------------------------------------------------------------------------

fn save_project_dir_to_agent(
    ws: &qwenpaw_agent::Workspace,
    project_dir: Option<&str>,
) -> ApiResult<()> {
    let mut guard = ws
        .config
        .write()
        .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
    match project_dir {
        None => {
            guard.project_dir = None;
            guard.project_dirs = Vec::new();
        }
        Some(pd) => {
            let mut ordered: Vec<BTreeMap<String, Value>> = Vec::new();
            let existing = guard.project_dirs.clone();
            let matched = existing.iter().find(|m| {
                m.get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s == pd)
            });
            let mut primary = BTreeMap::new();
            primary.insert("path".to_string(), json!(pd));
            primary.insert(
                "label".to_string(),
                matched
                    .and_then(|m| m.get("label"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            ordered.push(primary);
            for item in existing {
                if item.get("path").and_then(Value::as_str) != Some(pd) {
                    ordered.push(item);
                }
            }
            ordered.truncate(MAX_PROJECT_DIRS);
            guard.project_dir = Some(pd.to_string());
            guard.project_dirs = ordered;
        }
    }
    ws.config_store
        .save_agent_config(&ws.workspace_dir, &guard)
        .map_err(ApiError::from)
}

fn project_dirs_snapshot(ws: &qwenpaw_agent::Workspace) -> Value {
    let cfg = ws.config_snapshot();
    let ws_can = normalize_resolved_path(
        ws.workspace_dir
            .canonicalize()
            .unwrap_or_else(|_| ws.workspace_dir.clone()),
    );
    let mut entries: Vec<Value> = Vec::new();
    let mut source = "workspace";
    if !cfg.project_dirs.is_empty() {
        source = "agent";
        for item in &cfg.project_dirs {
            if let Some(p_str) = item.get("path").and_then(Value::as_str) {
                let p = PathBuf::from(p_str);
                let exists = p.is_dir();
                let is_ws = p
                    .canonicalize()
                    .map(normalize_resolved_path)
                    .is_ok_and(|c| c == ws_can);
                entries.push(json!({
                    "path": p_str,
                    "label": item.get("label").cloned().unwrap_or(Value::Null),
                    "exists": exists,
                    "nested_with": Value::Null,
                    "is_workspace": is_ws,
                }));
            }
        }
    } else if let Some(ref pd) = cfg.project_dir {
        source = "agent";
        let p = PathBuf::from(pd);
        let exists = p.is_dir();
        let is_ws = p
            .canonicalize()
            .map(normalize_resolved_path)
            .is_ok_and(|c| c == ws_can);
        entries.push(json!({
            "path": pd,
            "label": Value::Null,
            "exists": exists,
            "nested_with": Value::Null,
            "is_workspace": is_ws,
        }));
    } else {
        entries.push(json!({
            "path": ws.workspace_dir.to_string_lossy(),
            "label": Value::Null,
            "exists": ws.workspace_dir.is_dir(),
            "nested_with": Value::Null,
            "is_workspace": true,
        }));
    }
    json!({
        "project_dirs": entries,
        "source": source,
        "workspace_dir": ws.workspace_dir.to_string_lossy(),
        "workspace_exists": ws.workspace_dir.is_dir(),
    })
}

async fn get_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(project_dirs_snapshot(&ws)))
}

#[derive(Debug, Deserialize)]
struct ProjectDirPayload {
    path: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetProjectDirsRequest {
    project_dirs: Vec<ProjectDirPayload>,
}

async fn set_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<SetProjectDirsRequest>,
) -> ApiResult<CompactJson<Value>> {
    if body.project_dirs.is_empty() || body.project_dirs.len() > MAX_PROJECT_DIRS {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![json!("body"), json!("project_dirs")],
            msg: "project_dirs must contain 1..=10 items".to_string(),
            input: json!(body.project_dirs.len()),
        }]));
    }
    let mut normalized = Vec::new();
    for entry in body.project_dirs {
        let p = PathBuf::from(entry.path.trim());
        let can = p.canonicalize().map(normalize_resolved_path).map_err(|_| {
            ApiError::with_message(StatusCode::UNPROCESSABLE_ENTITY, entry.path.clone())
        })?;
        if !can.is_dir() {
            return Err(ApiError::with_message(
                StatusCode::UNPROCESSABLE_ENTITY,
                can.to_string_lossy(),
            ));
        }
        let mut m = BTreeMap::new();
        m.insert("path".to_string(), json!(can.to_string_lossy()));
        m.insert("label".to_string(), json!(entry.label));
        normalized.push(m);
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        guard.project_dir = normalized
            .first()
            .and_then(|m| m.get("path"))
            .and_then(Value::as_str)
            .map(str::to_string);
        guard.project_dirs = normalized;
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
    }
    Ok(CompactJson(project_dirs_snapshot(&ws)))
}

async fn clear_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    save_project_dir_to_agent(&ws, None)?;
    Ok(CompactJson(project_dirs_snapshot(&ws)))
}

async fn get_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let coding_dir = resolve_agent_primary_project_dir(&ws);
    let is_ws = coding_dir.canonicalize().ok().map(normalize_resolved_path)
        == ws
            .workspace_dir
            .canonicalize()
            .ok()
            .map(normalize_resolved_path);
    let name = coding_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    Ok(CompactJson(json!({
        "path": coding_dir.to_string_lossy(),
        "name": name,
        "is_workspace_default": is_ws,
        "workspace_dir": ws.workspace_dir.to_string_lossy(),
        "exists": coding_dir.exists(),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SetProjectRequest {
    #[serde(default)]
    path: Option<String>,
}

async fn set_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<SetProjectRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let resolved = match body.path {
        None => None,
        Some(ref raw) => {
            let p = PathBuf::from(raw);
            if !p.exists() {
                return Err(ApiError::bad_request(format!("Path does not exist: {raw}")));
            }
            if !p.is_dir() {
                return Err(ApiError::bad_request(format!(
                    "Path is not a directory: {raw}"
                )));
            }
            Some(
                normalize_resolved_path(p.canonicalize().unwrap_or(p))
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    };
    save_project_dir_to_agent(&ws, resolved.as_deref())?;
    let coding_dir = resolved
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| ws.workspace_dir.clone());
    Ok(CompactJson(json!({
        "path": coding_dir.to_string_lossy(),
        "name": coding_dir.file_name().and_then(|s| s.to_str()).unwrap_or(""),
        "is_workspace_default": resolved.is_none(),
    })))
}

#[derive(Debug, Deserialize)]
struct CreateProjectRequest {
    name: String,
}

async fn create_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<CreateProjectRequest>,
) -> ApiResult<CompactJson<Value>> {
    let name = body.name.trim();
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(ApiError::bad_request("Project name cannot be empty"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let base = ws.workspace_dir.join(CODING_PROJECT_SUBDIR);
    let target = base.join(name);
    fs::create_dir_all(&target).map_err(io_err)?;
    let _ = run_git(&ws, &target, &["init"]).await;
    let path_str = target.to_string_lossy().into_owned();
    save_project_dir_to_agent(&ws, Some(&path_str))?;
    Ok(CompactJson(json!({ "path": path_str, "name": name })))
}

#[derive(Debug, Deserialize)]
struct CloneProjectRequest {
    url: String,
    #[serde(default)]
    name: Option<String>,
}

async fn clone_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<CloneProjectRequest>,
) -> ApiResult<Sse<ReceiverStream<Result<SseEvent, Infallible>>>> {
    let url = body.url.trim().to_string();
    if url.is_empty() {
        return Err(ApiError::bad_request("URL cannot be empty"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut repo_name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| url.trim_end_matches('/').rsplit('/').next().unwrap_or(""))
        .to_string();
    if let Some(stripped) = repo_name.strip_suffix(".git") {
        repo_name = stripped.to_string();
    }
    if repo_name.is_empty()
        || repo_name.contains('/')
        || repo_name.contains('\\')
        || repo_name == ".."
    {
        return Err(ApiError::bad_request("Cannot derive repo name from URL"));
    }
    let base = ws.workspace_dir.join(CODING_PROJECT_SUBDIR);
    let target = base.join(&repo_name);
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(32);
    let ws_clone = Arc::clone(&ws);
    tokio::spawn(async move {
        let _ = fs::create_dir_all(&base);
        let spec = SpawnSpec::new(
            "git",
            [
                "clone",
                "--progress",
                url.as_str(),
                target.to_string_lossy().as_ref(),
            ],
        )
        .with_env("GIT_TERMINAL_PROMPT", "0")
        .with_timeout_ms(300_000);
        match ws_clone
            .process_spawner
            .spawn_interactive(spec, 160, 40)
            .await
        {
            Ok(mut proc) => {
                let mut buf = String::new();
                loop {
                    match proc.read_chunk_timeout(Duration::from_millis(200)) {
                        Ok(Some(chunk)) => {
                            if !chunk.is_empty() {
                                buf.push_str(&String::from_utf8_lossy(&chunk));
                                while let Some(idx) = buf.find(['\r', '\n']) {
                                    let line = buf[..idx].trim().to_string();
                                    buf = buf[idx + 1..].to_string();
                                    if !line.is_empty() {
                                        let _ = tx
                                            .send(Ok(SseEvent::default().data(
                                                json!({"type": "log", "line": line}).to_string(),
                                            )))
                                            .await;
                                    }
                                }
                            }
                            if let Ok(Some(code)) = proc.try_wait() {
                                if code == 0 {
                                    let _ = save_project_dir_to_agent(
                                        &ws_clone,
                                        Some(&target.to_string_lossy()),
                                    );
                                    let _ = tx
                                        .send(Ok(SseEvent::default().data(
                                            json!({
                                                "type": "done",
                                                "path": target.to_string_lossy(),
                                                "name": repo_name,
                                            })
                                            .to_string(),
                                        )))
                                        .await;
                                } else {
                                    let _ = tx
                                        .send(Ok(SseEvent::default().data(
                                            json!({
                                                "type": "error",
                                                "detail": format!("git clone exited with code {code}"),
                                            })
                                            .to_string(),
                                        )))
                                        .await;
                                }
                                break;
                            }
                        }
                        Ok(None) => {
                            let code = proc.try_wait().ok().flatten().unwrap_or(0);
                            if code == 0 {
                                let _ = save_project_dir_to_agent(
                                    &ws_clone,
                                    Some(&target.to_string_lossy()),
                                );
                                let _ = tx
                                    .send(Ok(SseEvent::default().data(
                                        json!({
                                            "type": "done",
                                            "path": target.to_string_lossy(),
                                            "name": repo_name,
                                        })
                                        .to_string(),
                                    )))
                                    .await;
                            } else {
                                let _ = tx
                                    .send(Ok(SseEvent::default().data(
                                        json!({
                                            "type": "error",
                                            "detail": format!("git clone exited with code {code}"),
                                        })
                                        .to_string(),
                                    )))
                                    .await;
                            }
                            break;
                        }
                        Err(err) => {
                            let _ = tx
                                .send(Ok(SseEvent::default().data(
                                    json!({"type": "error", "detail": err.to_string()}).to_string(),
                                )))
                                .await;
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                let _ = tx
                    .send(Ok(SseEvent::default().data(
                        json!({"type": "error", "detail": err.to_string()}).to_string(),
                    )))
                    .await;
            }
        }
    });
    Ok(sse_from_mpsc(rx))
}

#[derive(Debug, Deserialize)]
struct ImportLocalRequest {
    path: String,
    #[serde(default)]
    name: Option<String>,
}

const SENSITIVE_DIR_NAMES: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".claude",
    ".password-store",
];
const SENSITIVE_FILE_NAMES: &[&str] = &[
    ".env",
    ".netrc",
    ".npmrc",
    ".yarnrc",
    ".pypirc",
    ".gitconfig",
    ".git-credentials",
    ".terraformrc",
    ".vault-token",
];

fn resolve_home_dir() -> Option<PathBuf> {
    current_home_dir()
        .and_then(|p| p.canonicalize().ok())
        .map(normalize_resolved_path)
}

fn copy_filtered_project_tree(
    root: &Path,
    src: &Path,
    dst: &Path,
    excluded: &mut Vec<String>,
) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let fname = entry.file_name().to_string_lossy().to_string();
        let low = fname.to_ascii_lowercase();
        let p = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_symlink()) {
            continue;
        }
        if matches!(
            low.as_str(),
            "node_modules"
                | ".next"
                | "dist"
                | "build"
                | "__pycache__"
                | ".cache"
                | ".venv"
                | "venv"
                | ".mypy_cache"
                | ".tox"
        ) || low.ends_with(".egg-info")
        {
            continue;
        }
        if SENSITIVE_DIR_NAMES.contains(&low.as_str())
            || SENSITIVE_FILE_NAMES.contains(&low.as_str())
        {
            if let Ok(rel) = p.strip_prefix(root) {
                excluded.push(rel.to_string_lossy().replace('\\', "/"));
            }
            continue;
        }
        if p.is_dir() {
            copy_filtered_project_tree(root, &p, &dst.join(&fname), excluded)?;
        } else if p.is_file() {
            fs::copy(&p, dst.join(&fname))?;
        }
    }
    Ok(())
}

async fn import_local(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<ImportLocalRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let source = PathBuf::from(body.path.trim())
        .canonicalize()
        .map(normalize_resolved_path)
        .map_err(|_| ApiError::bad_request(format!("Path does not exist: {}", body.path)))?;
    if !source.is_dir() {
        return Err(ApiError::bad_request(format!(
            "Not a directory: {}",
            source.display()
        )));
    }
    let home =
        resolve_home_dir().ok_or_else(|| ApiError::forbidden("Home directory is unavailable"))?;
    if !source.starts_with(&home) {
        return Err(ApiError::forbidden(format!(
            "Source must be under home directory: {}",
            home.display()
        )));
    }
    if source == home {
        return Err(ApiError::forbidden(
            "Cannot import the entire home directory",
        ));
    }
    if let Ok(rel) = source.strip_prefix(&home) {
        for comp in rel.components() {
            let low = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if SENSITIVE_DIR_NAMES.contains(&low.as_str())
                || SENSITIVE_FILE_NAMES.contains(&low.as_str())
            {
                return Err(ApiError::forbidden(format!(
                    "Path contains sensitive component: {low}"
                )));
            }
        }
    }

    let dest_name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            source
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("project")
                .to_string()
        });
    let dest = ws
        .workspace_dir
        .join(CODING_PROJECT_SUBDIR)
        .join(&dest_name);
    let mut excluded = Vec::new();
    copy_filtered_project_tree(&source, &source, &dest, &mut excluded)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    excluded.sort();
    excluded.dedup();

    let dest_str = dest.to_string_lossy().into_owned();
    save_project_dir_to_agent(&ws, Some(&dest_str))?;
    let mut resp = json!({ "path": dest_str, "name": dest_name });
    if !excluded.is_empty() {
        resp["excluded"] = json!(excluded);
    }
    Ok(CompactJson(resp))
}

#[derive(Debug, Deserialize)]
struct UploadProjectZipQuery {
    name: String,
}

async fn upload_zip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<UploadProjectZipQuery>,
    mut multipart: Multipart,
) -> ApiResult<CompactJson<Value>> {
    let name = query.name.trim();
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
        return Err(ApiError::bad_request("Invalid project name"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let dest = ws.workspace_dir.join(CODING_PROJECT_SUBDIR).join(name);

    let mut bytes = Vec::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?
    {
        if field.name() == Some("file") || field.file_name().is_some() {
            bytes = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(e.to_string()))?
                .to_vec();
            break;
        }
    }
    if bytes.is_empty() {
        return Err(ApiError::bad_request("Missing zip upload"));
    }
    extract_zip_bytes_to_dir(&bytes, &dest).map_err(ApiError::bad_request)?;
    let (_, needs_init) = resolve_git_branch(&ws, &dest).await?;
    if needs_init {
        let _ = auto_init_git_repo(&ws, &dest).await?;
    }
    let dest_str = dest.to_string_lossy().into_owned();
    save_project_dir_to_agent(&ws, Some(&dest_str))?;
    Ok(CompactJson(json!({ "path": dest_str, "name": name })))
}

#[derive(Debug, Default, Deserialize)]
struct BrowseDirsQuery {
    #[serde(default = "default_tilde")]
    path: String,
    #[serde(default)]
    show_hidden: bool,
}

fn default_tilde() -> String {
    "~".to_string()
}

#[cfg(windows)]
fn list_windows_drives_response() -> Value {
    let mut dirs = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let root = format!("{drive}\\");
        if Path::new(&root).exists() {
            dirs.push(json!({ "name": drive, "path": root }));
        }
    }
    json!({
        "current": "/",
        "parent": Value::Null,
        "dirs": dirs,
        "selectable": false,
    })
}

async fn browse_dirs(Query(query): Query<BrowseDirsQuery>) -> ApiResult<CompactJson<Value>> {
    #[cfg(windows)]
    if query.path == "/" || query.path == "\\" {
        return Ok(CompactJson(list_windows_drives_response()));
    }

    let raw = if query.path == "~" {
        resolve_home_dir().ok_or_else(|| ApiError::bad_request("Home directory is unavailable"))?
    } else if let Some(rest) = query
        .path
        .strip_prefix("~/")
        .or_else(|| query.path.strip_prefix("~\\"))
    {
        let home = resolve_home_dir()
            .ok_or_else(|| ApiError::bad_request("Home directory is unavailable"))?;
        if rest.is_empty() {
            home
        } else {
            home.join(rest)
        }
    } else {
        PathBuf::from(&query.path)
    };
    let target = raw
        .canonicalize()
        .map(normalize_resolved_path)
        .map_err(|_| ApiError::bad_request(format!("Path does not exist: {}", query.path)))?;
    if !target.is_dir() {
        return Err(ApiError::bad_request(format!(
            "Not a directory: {}",
            target.display()
        )));
    }
    let mut dirs = Vec::new();
    let rd = fs::read_dir(&target)
        .map_err(|_| ApiError::forbidden(format!("Permission denied: {}", target.display())))?;
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if !query.show_hidden && name.starts_with('.') {
            continue;
        }
        if entry.path().is_dir() {
            dirs.push(json!({
                "name": name,
                "path": entry.path().to_string_lossy(),
            }));
        }
    }
    let parent = target.parent().map(|p| p.to_string_lossy().into_owned());
    #[cfg(windows)]
    let parent = parent.or_else(|| Some("/".to_string()));
    Ok(CompactJson(json!({
        "current": target.to_string_lossy(),
        "parent": parent,
        "dirs": dirs,
    })))
}

#[derive(Debug, Deserialize)]
struct CreateDirectoryRequest {
    parent: String,
    name: String,
}

async fn create_browsed_directory(
    JsonBody(body): JsonBody<CreateDirectoryRequest>,
) -> ApiResult<Response> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("Directory name cannot be empty"));
    }
    if name == "." || name == ".." {
        return Err(ApiError::bad_request(
            "Directory name must be a direct child name",
        ));
    }
    if name.chars().any(|c| {
        matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (c as u32) < 32
    }) {
        return Err(ApiError::bad_request(
            "Directory name contains invalid characters",
        ));
    }
    if name.ends_with([' ', '.']) {
        return Err(ApiError::bad_request(
            "Directory name cannot end with a space or dot",
        ));
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(ApiError::bad_request("Directory name is reserved"));
    }
    let parent_raw = body.parent.trim();
    #[cfg(windows)]
    if parent_raw == "/" || parent_raw == "\\" {
        return Err(ApiError::bad_request(
            "Cannot create a directory under the virtual drive root",
        ));
    }
    let parent_input = if parent_raw == "~" {
        resolve_home_dir().ok_or_else(|| ApiError::bad_request("Home directory is unavailable"))?
    } else if let Some(rest) = parent_raw
        .strip_prefix("~/")
        .or_else(|| parent_raw.strip_prefix("~\\"))
    {
        let home = resolve_home_dir()
            .ok_or_else(|| ApiError::bad_request("Home directory is unavailable"))?;
        if rest.is_empty() {
            home
        } else {
            home.join(rest)
        }
    } else {
        PathBuf::from(parent_raw)
    };
    let parent = parent_input
        .canonicalize()
        .map(normalize_resolved_path)
        .map_err(|_| ApiError::bad_request(format!("Path does not exist: {}", body.parent)))?;
    if !parent.is_dir() {
        return Err(ApiError::bad_request(format!(
            "Not a directory: {}",
            parent.display()
        )));
    }
    let target = parent.join(name);
    if target.exists() {
        return Err(ApiError::conflict(format!(
            "Directory already exists: {}",
            target.display()
        )));
    }
    fs::create_dir(&target).map_err(io_err)?;
    Ok(compact_json_response(
        StatusCode::CREATED,
        &json!({
            "path": target.to_string_lossy(),
            "name": name,
        }),
    ))
}

async fn list_projects(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let base = ws.workspace_dir.join(CODING_PROJECT_SUBDIR);
    if !base.exists() {
        return Ok(CompactJson(Vec::new()));
    }
    let current = resolve_agent_primary_project_dir(&ws)
        .canonicalize()
        .ok()
        .map(normalize_resolved_path);
    let mut results = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(&base).map_err(io_err)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            let is_git = p.join(".git").exists();
            let is_active =
                p.canonicalize().ok().map(normalize_resolved_path) == current && current.is_some();
            results.push(json!({
                "path": p.to_string_lossy(),
                "name": entry.file_name().to_string_lossy(),
                "is_git": is_git,
                "is_active": is_active,
            }));
        }
    }
    Ok(CompactJson(results))
}

// ---------------------------------------------------------------------------
// Checkpoints (/api/workspace/checkpoints/* via CheckpointRepo)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointSettings {
    #[serde(default)]
    auto_enabled: bool,
    #[serde(default = "default_gc_keep_count")]
    gc_keep_count: usize,
    #[serde(default = "default_gc_keep_days")]
    gc_keep_days: usize,
    #[serde(default = "default_pre_restore_days")]
    pre_restore_retention_days: usize,
}

fn default_gc_keep_count() -> usize {
    20
}
fn default_gc_keep_days() -> usize {
    7
}
fn default_pre_restore_days() -> usize {
    7
}

impl Default for CheckpointSettings {
    fn default() -> Self {
        Self {
            auto_enabled: false,
            gc_keep_count: 20,
            gc_keep_days: 7,
            pre_restore_retention_days: 7,
        }
    }
}

fn checkpoint_repo_dir(ws_dir: &Path) -> PathBuf {
    ws_dir.join(".checkpoints")
}

fn load_checkpoint_settings(ws_dir: &Path) -> CheckpointSettings {
    let p = checkpoint_repo_dir(ws_dir).join("settings.json");
    fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_checkpoint_settings(ws_dir: &Path, settings: &CheckpointSettings) -> ApiResult<()> {
    let dir = checkpoint_repo_dir(ws_dir);
    fs::create_dir_all(&dir).map_err(io_err)?;
    write_json_atomic(&dir.join("settings.json"), settings, Some(0o644)).map_err(ApiError::from)
}

fn open_checkpoint_repo(ws_dir: &Path) -> ApiResult<CheckpointRepo> {
    CheckpointRepo::init_or_open(checkpoint_repo_dir(ws_dir), ws_dir).map_err(ApiError::from)
}

async fn checkpoint_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let settings = load_checkpoint_settings(&ws.workspace_dir);
    let repo_dir = checkpoint_repo_dir(&ws.workspace_dir);
    let has_checkpoints = if repo_dir.exists() {
        open_checkpoint_repo(&ws.workspace_dir)
            .and_then(|r| r.list_checkpoints(None, Some(1)).map_err(ApiError::from))
            .map(|list| !list.is_empty())
            .unwrap_or(false)
    } else {
        false
    };
    Ok(CompactJson(json!({
        "auto_enabled": settings.auto_enabled,
        "has_checkpoints": has_checkpoints,
        "workspace_dir": ws.workspace_dir.to_string_lossy(),
    })))
}

#[derive(Debug, Deserialize)]
struct AutoRequest {
    enabled: bool,
}

async fn set_checkpoint_auto(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<AutoRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut settings = load_checkpoint_settings(&ws.workspace_dir);
    settings.auto_enabled = body.enabled;
    save_checkpoint_settings(&ws.workspace_dir, &settings)?;
    Ok(CompactJson(
        json!({ "auto_enabled": settings.auto_enabled }),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct GraphQuery {
    #[serde(default = "default_graph_limit")]
    limit: usize,
}

fn default_graph_limit() -> usize {
    500
}

async fn checkpoint_graph(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<GraphQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let limit = query.limit.clamp(1, 1000);
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let entries = repo
        .list_checkpoints(None, Some(limit))
        .map_err(ApiError::from)?;
    let chats = ws.chat_repo.list_chats().await.unwrap_or_default();
    let sessions: Vec<Value> = chats
        .iter()
        .filter(|c| !c.session_id.is_empty())
        .map(|c| {
            json!({
                "chat_id": c.id,
                "session_key": format!("{}:{}:{}", c.channel, c.user_id, c.session_id),
                "session_id": c.session_id,
                "user_id": c.user_id,
                "channel": c.channel,
                "title": c.name,
                "archived": c.archived(),
            })
        })
        .collect();

    let mut auto_cnt = 0usize;
    let mut snap_cnt = 0usize;
    let mut safety_cnt = 0usize;
    let mut head_cnt = 0usize;
    let nodes: Vec<Value> = entries
        .iter()
        .map(|e| {
            match e.kind.as_str() {
                "auto" => auto_cnt += 1,
                "snap" => snap_cnt += 1,
                "pre-restore" | "pre_restore" => safety_cnt += 1,
                _ => {}
            }
            if e.is_head {
                head_cnt += 1;
            }
            let sha: String = e.commit.chars().take(12).collect();
            json!({
                "ref": e.r#ref,
                "kind": e.kind,
                "session_key": e.session_key,
                "name": e.name,
                "commit": e.commit,
                "sha": sha,
                "timestamp_ms": e.timestamp_ms,
                "subject": e.subject,
                "query": e.query,
                "channel": e.channel,
                "restore_index": e.restore_index,
                "parent_commit": e.parent_commit,
                "is_head": e.is_head,
                "session_title": "",
                "chat_id": "",
            })
        })
        .collect();

    let truncated = nodes.len() == limit;
    Ok(CompactJson(json!({
        "nodes": nodes,
        "sessions": sessions,
        "summary": {
            "total": nodes.len(),
            "auto": auto_cnt,
            "snapshots": snap_cnt,
            "safety": safety_cnt,
            "heads": head_cnt,
        },
        "truncated": truncated,
    })))
}

#[derive(Debug, Deserialize)]
struct SnapshotRequest {
    session_id: String,
    #[serde(default)]
    user_id: String,
    #[serde(default = "default_console")]
    channel: String,
    #[serde(default)]
    name: String,
}

fn default_console() -> String {
    "console".to_string()
}

impl RequiredFields for SnapshotRequest {
    fn required_fields() -> &'static [&'static str] {
        &["session_id"]
    }
}

async fn create_checkpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<SnapshotRequest>,
) -> ApiResult<CompactJson<qwenpaw_storage::SnapshotResult>> {
    if body.session_id.is_empty() {
        return Err(ApiError::bad_request("session_id must not be empty"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let session_key = format!("{}:{}:{}", body.channel, body.user_id, body.session_id);
    let snap_name = if body.name.trim().is_empty() {
        format!("snap-{}", Utc::now().timestamp_millis())
    } else {
        body.name.trim().to_string()
    };
    let res = repo
        .create_snapshot(
            &session_key,
            "snap",
            &snap_name,
            &snap_name,
            None,
            &body.channel,
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(res))
}

#[derive(Debug, Deserialize)]
struct RestoreRequest {
    commit: String,
    #[allow(dead_code)]
    session_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    user_id: String,
    #[serde(default = "default_console")]
    #[allow(dead_code)]
    channel: String,
    #[serde(default)]
    include_memory: bool,
    #[serde(default)]
    include_files: bool,
    #[serde(default)]
    files: Option<Vec<String>>,
}

impl RequiredFields for RestoreRequest {
    fn required_fields() -> &'static [&'static str] {
        &["commit", "session_id"]
    }
}

async fn preview_checkpoint_restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<RestoreRequest>,
) -> ApiResult<CompactJson<qwenpaw_storage::RestoreResult>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let res = repo
        .restore(
            &body.commit,
            body.include_memory,
            body.include_files,
            true,
            false,
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(res))
}

async fn apply_checkpoint_restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<RestoreRequest>,
) -> ApiResult<CompactJson<qwenpaw_storage::RestoreResult>> {
    if body.include_files && body.files.as_ref().is_none_or(Vec::is_empty) {
        return Err(ApiError::bad_request(
            "Select at least one file before restoring files.",
        ));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let res = repo
        .restore(
            &body.commit,
            body.include_memory,
            body.include_files,
            false,
            true,
        )
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(res))
}

#[derive(Debug, Default, Deserialize)]
struct GcRequest {
    #[serde(default)]
    #[allow(dead_code)]
    compact: bool,
    #[serde(default)]
    keep_count: Option<usize>,
    #[serde(default)]
    #[allow(dead_code)]
    keep_days: Option<usize>,
    #[serde(default)]
    #[allow(dead_code)]
    pre_restore_days: Option<usize>,
}

async fn preview_checkpoint_gc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<GcRequest>,
) -> ApiResult<CompactJson<qwenpaw_storage::GcResult>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let settings = load_checkpoint_settings(&ws.workspace_dir);
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let res = repo
        .gc(body.keep_count.unwrap_or(settings.gc_keep_count), true)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(res))
}

async fn apply_checkpoint_gc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<GcRequest>,
) -> ApiResult<CompactJson<qwenpaw_storage::GcResult>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let settings = load_checkpoint_settings(&ws.workspace_dir);
    let repo = open_checkpoint_repo(&ws.workspace_dir)?;
    let res = repo
        .gc(body.keep_count.unwrap_or(settings.gc_keep_count), false)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(CompactJson(res))
}

async fn get_checkpoint_gc_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let settings = load_checkpoint_settings(&ws.workspace_dir);
    Ok(CompactJson(json!({
        "gc_keep_count": settings.gc_keep_count,
        "gc_keep_days": settings.gc_keep_days,
        "pre_restore_retention_days": settings.pre_restore_retention_days,
    })))
}

#[derive(Debug, Deserialize)]
struct GcSettingsRequest {
    gc_keep_count: usize,
    gc_keep_days: usize,
    pre_restore_retention_days: usize,
}

async fn update_checkpoint_gc_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<GcSettingsRequest>,
) -> ApiResult<CompactJson<Value>> {
    if body.gc_keep_count > 1_000_000
        || body.gc_keep_days > 36_500
        || body.pre_restore_retention_days > 36_500
    {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "less_than_equal".to_string(),
            loc: vec![json!("body")],
            msg: "GC retention limits out of range".to_string(),
            input: json!({}),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut settings = load_checkpoint_settings(&ws.workspace_dir);
    settings.gc_keep_count = body.gc_keep_count;
    settings.gc_keep_days = body.gc_keep_days;
    settings.pre_restore_retention_days = body.pre_restore_retention_days;
    save_checkpoint_settings(&ws.workspace_dir, &settings)?;
    Ok(CompactJson(json!({
        "gc_keep_count": settings.gc_keep_count,
        "gc_keep_days": settings.gc_keep_days,
        "pre_restore_retention_days": settings.pre_restore_retention_days,
    })))
}

async fn reset_checkpoints(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let settings = load_checkpoint_settings(&ws.workspace_dir);
    let repo_dir = checkpoint_repo_dir(&ws.workspace_dir);
    if repo_dir.exists() {
        let _ = fs::remove_dir_all(&repo_dir);
    }
    save_checkpoint_settings(&ws.workspace_dir, &settings)?;
    Ok(CompactJson(json!({
        "reset": true,
        "auto_enabled": settings.auto_enabled,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::build_app;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn workspace_golden_cases_51_to_56_parity_and_crud() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let app = build_app(state);

        // 51-workspace-files
        let r51 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/files")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r51.status(), StatusCode::OK);
        assert_eq!(
            String::from_utf8(r51.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
            "[]"
        );

        // Write & read working MD file
        let r_put = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/workspace/files/TEST.md")
                    .body(Body::from(r#"{"content":"hello md"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_put.status(), StatusCode::OK);
        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/files/TEST.md")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);

        // 52-workspace-memory
        let r52 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/memory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r52.status(), StatusCode::OK);
        assert_eq!(
            String::from_utf8(r52.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
            "[]"
        );

        // 53-workspace-language
        let r53 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/language")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r53.status(), StatusCode::OK);
        assert_eq!(
            String::from_utf8(r53.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
            r#"{"language":"zh","agent_id":"default"}"#
        );

        // 54-workspace-system-prompt-files
        let r54 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/system-prompt-files")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r54.status(), StatusCode::OK);
        assert_eq!(
            String::from_utf8(r54.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap(),
            r#"["AGENTS.md","SOUL.md","PROFILE.md"]"#
        );

        // 55-workspace-commands-available
        let r55 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/commands/available")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r55.status(), StatusCode::OK);
        let cmds_bytes = r55.into_body().collect().await.unwrap().to_bytes();
        let cmds_str = std::str::from_utf8(&cmds_bytes).unwrap();
        assert!(cmds_str.starts_with(r#"{"commands":[{"name":"#));
        assert!(cmds_str.contains(r#""description":"#));
        let cmds: Value = serde_json::from_slice(&cmds_bytes).unwrap();
        assert_eq!(cmds["commands"].as_array().unwrap().len(), 37);

        // 56-workspace-checkpoints-status + snapshot + graph
        let r56 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/checkpoints/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r56.status(), StatusCode::OK);
        let cp: Value =
            serde_json::from_slice(&r56.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(cp["auto_enabled"], false);
        assert_eq!(cp["has_checkpoints"], false);
        assert!(Path::new(cp["workspace_dir"].as_str().unwrap())
            .ends_with(Path::new("workspaces").join("default")));

        let r_snap = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/workspace/checkpoints/snapshot")
                    .body(Body::from(
                        r#"{"session_id":"s1","user_id":"u1","name":"snap1"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_snap.status(), StatusCode::OK);

        // Unified files tree + content + ETag conflict check
        let r_put_txt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/workspace/file-content?path=hello.txt&root=workspace")
                    .body(Body::from(r#"{"content":"hello world"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_put_txt.status(), StatusCode::OK);

        let r_get_txt = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/file-content?path=hello.txt&root=workspace")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get_txt.status(), StatusCode::OK);
        let txt_json: Value =
            serde_json::from_slice(&r_get_txt.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(txt_json["content"], "hello world");

        // File preview: workspace file -> 200, secret dir -> 403, outside when disabled -> 403
        let ws_txt_path = tmp
            .path()
            .join("work")
            .join("workspaces")
            .join("default")
            .join("hello.txt");
        let r_prev_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/files/preview/{}",
                        ws_txt_path
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_prev_ok.status(), StatusCode::OK);

        let secret_file = tmp.path().join("secret").join("dummy_secret.txt");
        fs::write(&secret_file, "secret").unwrap();
        let r_prev_sec = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/files/preview/{}",
                        secret_file
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_prev_sec.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn preview_file_safeguards_and_windows_portability_helpers() {
        assert_eq!(
            percent_decode_path("dir%20name/a+b%2Bc.txt"),
            "dir name/a+b+c.txt"
        );
        assert_eq!(
            normalize_preview_windows_drive_prefix(r"/C:/Users/alice/a.txt".to_string()),
            r"C:/Users/alice/a.txt"
        );
        assert_eq!(
            normalize_preview_windows_drive_prefix(r"\D:\work\b.txt".to_string()),
            r"D:\work\b.txt"
        );

        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();

        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_ok = outside_dir.join("benign+report.txt");
        fs::write(&outside_ok, "ok outside").unwrap();

        let configured_sensitive = outside_dir.join("vault_token.txt");
        fs::write(&configured_sensitive, "sensitive-token").unwrap();

        let ws_rel_sensitive = state
            .working_dir
            .join("workspaces")
            .join("default")
            .join("creds.env");
        fs::write(&ws_rel_sensitive, "SECRET=1").unwrap();

        let html_file = state
            .working_dir
            .join("workspaces")
            .join("default")
            .join("index.html");
        fs::write(&html_file, "<h1>hi</h1>").unwrap();

        let ws_plus_file = state
            .working_dir
            .join("workspaces")
            .join("default")
            .join("a+b.txt");
        fs::write(&ws_plus_file, "plus preserved").unwrap();

        let untracked_file = outside_dir.join("new.txt");
        fs::write(&untracked_file, "line1\r\nline2").unwrap();
        let synth = synthesize_untracked_diff(&untracked_file, "new.txt");
        assert!(synth.contains(
            "+++ b/new.txt\n@@ -0,0 +1,2 @@\n+line1\n+line2\n\\ No newline at end of file\n"
        ));

        // Configure sensitive files (including a path relative to working_dir and an absolute outside file)
        state
            .config_store
            .mutate_config(|cfg| {
                cfg.security.file_guard.allow_preview_outside_workspace = true;
                cfg.security.file_guard.sensitive_files = vec![
                    configured_sensitive.to_string_lossy().into_owned(),
                    "workspaces/default/creds.env".to_string(),
                ];
                Ok(())
            })
            .unwrap();
        let app = build_app(Arc::clone(&state));

        // Safeguard (b): Benign file outside workspace MUST be permitted when allow_preview_outside_workspace == true
        let r_out_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/files/preview/{}",
                        outside_ok
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_out_ok.status(), StatusCode::OK);

        // `+` in filename preserved (not decoded as space)
        let r_plus = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/files/preview/{}",
                        ws_plus_file
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_plus.status(), StatusCode::OK);

        // Safeguard (a): Configured sensitive files MUST be blocked even when allow_preview_outside_workspace == true
        for sens in [&configured_sensitive, &ws_rel_sensitive] {
            let r_sens = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/api/files/preview/{}",
                            sens.to_string_lossy()
                                .replace('\\', "/")
                                .trim_start_matches('/')
                        ))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r_sens.status(), StatusCode::FORBIDDEN);
            let body = String::from_utf8(
                r_sens
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains("SENSITIVE_FILE_BLOCKED"), "body: {body}");
        }

        // Outside workspace MUST be blocked when allow_preview_outside_workspace == false
        state
            .config_store
            .mutate_config(|cfg| {
                cfg.security.file_guard.allow_preview_outside_workspace = false;
                Ok(())
            })
            .unwrap();
        let r_out_denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/files/preview/{}",
                        outside_ok
                            .to_string_lossy()
                            .replace('\\', "/")
                            .trim_start_matches('/')
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_out_denied.status(), StatusCode::FORBIDDEN);
        let denied_body = String::from_utf8(
            r_out_denied
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            denied_body.contains("OUTSIDE_WORKSPACE"),
            "body: {denied_body}"
        );

        // HTML file URI returns canonical file:/// URI
        let r_html = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/workspace/html-file-uri?path=index.html&root=workspace")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_html.status(), StatusCode::OK);
        let html_v: Value =
            serde_json::from_slice(&r_html.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let uri_str = html_v["uri"].as_str().unwrap();
        assert!(uri_str.starts_with("file:///"), "uri: {uri_str}");
        assert!(!uri_str.starts_with("file:////?/"), "uri: {uri_str}");

        // browse-dirs/create rejects Windows reserved names & trailing dots
        for bad_name in ["CON", "nul.txt", "bad."] {
            let r_bad_dir = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/workspace/project-directory/browse-dirs/create")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "parent": outside_dir.to_string_lossy(),
                                "name": bad_name,
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                r_bad_dir.status(),
                StatusCode::BAD_REQUEST,
                "name={bad_name}"
            );
        }
    }

    #[test]
    fn parse_git_porcelain_changes_handles_non_ascii_and_short_lines() {
        let sample = "\
🔥a
a🔥b
中文ab
 M src/中文.rs
R  old.rs -> new/dir/
?? untracked.txt
";
        let changes = parse_git_porcelain_changes(sample);
        assert_eq!(changes.len(), 3);
        assert_eq!(
            changes[0],
            json!({"path": "src/中文.rs", "status": "M", "staged": false})
        );
        assert_eq!(
            changes[1],
            json!({"path": "new/dir", "status": "R", "staged": true})
        );
        assert_eq!(
            changes[2],
            json!({"path": "untracked.txt", "status": "?", "staged": false})
        );
    }
}
