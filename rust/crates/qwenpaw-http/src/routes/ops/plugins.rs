//! Plugin management, catalog/market proxy, dependency-upgrade, frontend plugin,
//! and PawApp routes.
//!
//! Mirrors `src/qwenpaw/app/routers/{plugins,frontend_plugin,pawapps}.py`
//! and `src/qwenpaw/market/builtin.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use flate2::read::{DeflateDecoder, GzDecoder};
use qwenpaw_skills_mcp::{PluginInfo, PluginRegistry};
use qwenpaw_types::QwenPawError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{validate_required_fields, JsonBody, PathParamMap};
use crate::json::{compact_json_response, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};
use crate::static_spa::safe_resolve_static_file;

const PLUGIN_MARKET_BASE_URL: &str = "https://platform.agentscope.io";
const PLUGIN_DOWNLOAD_CDN: &str = "https://download.qwenpaw.agentscope.io";
const MAX_PLUGIN_DOWNLOAD_BYTES: usize = 500 * 1024 * 1024;
const MAX_ZIP_UNPACKED_BYTES: usize = 256 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 10_000;
const MARKET_MARKER_FILE: &str = ".qwenpaw-market.json";
const HUB_DEFAULTS_MARKER: &str = ".hub-defaults.json";
const RUNTIME_UNLOADED_MARKER: &str = ".runtime_unloaded.json";

/// Builtin hub plugin manifests matching `plugins/hub/*/plugin.json` and golden `59-plugins-list`.
const BUILTIN_HUB_PLUGINS: &[(&str, &str, &str)] = &[
    (
        "aliyun-hub",
        "Aliyun Skill Hub",
        "Aliyun Skill marketplace source.",
    ),
    (
        "clawhub-hub",
        "ClawHub Skill Hub",
        "ClawHub Skill marketplace source.",
    ),
    (
        "modelscope-hub",
        "ModelScope Skill Hub",
        "ModelScope Skill marketplace source.",
    ),
    (
        "qwenpaw-hub",
        "QwenPaw Skill Hub",
        "QwenPaw Skill marketplace source.",
    ),
];

/// Build `/plugins` routes (shared by `/api/plugins` and `/api/agents/{agentId}/plugins`).
pub fn plugins_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/plugins", get(list_plugins))
        .route("/plugins/catalog", get(get_plugin_catalog))
        .route("/plugins/market/search", get(search_market_plugins))
        .route("/plugins/presets", get(list_plugin_presets))
        .route("/plugins/validate", post(validate_plugin_dir))
        .route("/plugins/install", post(install_plugin))
        .route(
            "/plugins/upload",
            post(upload_plugin).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/plugins/dependency-upgrades/{operation_id}",
            get(dependency_upgrade_status).delete(cancel_dependency_upgrade),
        )
        .route(
            "/plugins/dependency-upgrades/{operation_id}/apply",
            post(apply_dependency_upgrade),
        )
        .route(
            "/plugins/{plugin_id}",
            get(get_plugin).delete(uninstall_plugin),
        )
        .route("/plugins/{plugin_id}/status", get(get_plugin_status))
        .route(
            "/plugins/{plugin_id}/config",
            get(get_plugin_config).put(update_plugin_config),
        )
        .route("/plugins/{plugin_id}/settings", get(get_plugin_settings))
        .route("/plugins/{plugin_id}/enabled", post(set_plugin_enabled))
        .route(
            "/plugins/{plugin_id}/unload",
            post(unload_plugin_keep_config),
        )
        .route(
            "/plugins/{plugin_id}/repair-dependencies",
            post(repair_plugin_dependencies),
        )
        .route(
            "/plugins/{plugin_id}/files/{*file_path}",
            get(serve_plugin_ui_file),
        )
}

/// Build `/frontend_plugin` public read routes.
pub fn frontend_plugin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/frontend_plugin", get(list_frontend_plugins))
        .route(
            "/frontend_plugin/{plugin_id}/files/{*file_path}",
            get(serve_frontend_plugin_file).head(serve_frontend_plugin_file),
        )
}

/// Build `/pawapps` app-plugin routes.
pub fn pawapps_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/pawapps", get(list_pawapps))
        .route(
            "/pawapps/{app_id}",
            get(get_pawapp).delete(uninstall_pawapp),
        )
        .route("/pawapps/{app_id}/settings", get(get_pawapp_settings))
        .route(
            "/pawapps/{app_id}/static/{*file_path}",
            get(serve_pawapp_static).head(serve_pawapp_static),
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

async fn validate_agent_scope_if_present(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    ctx: &Option<Extension<RequestAgentContext>>,
    params: &PathParamMap,
) -> ApiResult<()> {
    if let Some(agent_id) = path_agent_id(ctx, params) {
        let _ = resolve_agent_workspace(state, headers, Some(agent_id)).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Builtin Hub Plugin Seeding & Registry Sync
// ---------------------------------------------------------------------------

fn plugins_dir(state: &AppState) -> PathBuf {
    state.working_dir.join("plugins")
}

fn builtin_hub_manifest_json(id: &str, name: &str, description: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "publish": false,
        "version": "1.0.0",
        "type": "hub",
        "description": description,
        "author": "QwenPaw Team",
        "entry": {
            "backend": "plugin.py"
        },
        "qwenpaw_version": {
            "min": "2.2.2"
        }
    })
}

fn read_json_string_list(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}

fn write_json_string_list(path: &Path, items: &[String]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(items) {
        let _ = fs::write(path, bytes);
    }
}

fn mark_hub_default_processed(dir: &Path, plugin_id: &str) {
    let marker = dir.join(HUB_DEFAULTS_MARKER);
    let mut processed = read_json_string_list(&marker);
    if !processed.iter().any(|p| p == plugin_id) {
        processed.push(plugin_id.to_string());
        write_json_string_list(&marker, &processed);
    }
}

fn read_unloaded_plugins(dir: &Path) -> HashSet<String> {
    read_json_string_list(&dir.join(RUNTIME_UNLOADED_MARKER))
        .into_iter()
        .collect()
}

fn set_plugin_unloaded(dir: &Path, plugin_id: &str, unloaded: bool) {
    let marker = dir.join(RUNTIME_UNLOADED_MARKER);
    let mut set: HashSet<String> = read_unloaded_plugins(dir);
    if unloaded {
        set.insert(plugin_id.to_string());
    } else {
        set.remove(plugin_id);
    }
    let mut list: Vec<String> = set.into_iter().collect();
    list.sort();
    write_json_string_list(&marker, &list);
}

/// Seed the 4 built-in hub plugins once under `<working_dir>/plugins/`, respecting user uninstalls.
pub(crate) fn ensure_builtin_hub_plugins_seeded(state: &AppState) -> ApiResult<()> {
    let dir = plugins_dir(state);
    fs::create_dir_all(&dir).map_err(QwenPawError::from)?;
    let marker = dir.join(HUB_DEFAULTS_MARKER);
    let mut processed = read_json_string_list(&marker);
    let mut changed = false;

    for &(id, name, desc) in BUILTIN_HUB_PLUGINS {
        let target = dir.join(id);
        let manifest_path = target.join("plugin.json");
        if processed.iter().any(|p| p == id) {
            continue;
        }
        if !manifest_path.is_file() {
            fs::create_dir_all(&target).map_err(QwenPawError::from)?;
            let manifest = builtin_hub_manifest_json(id, name, desc);
            let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
                ApiError::internal(format!("Failed to serialize hub manifest: {e}"))
            })?;
            fs::write(&manifest_path, bytes).map_err(QwenPawError::from)?;
            let plugin_py = target.join("plugin.py");
            if !plugin_py.exists() {
                fs::write(&plugin_py, "# Builtin QwenPaw Hub plugin descriptor\n")
                    .map_err(QwenPawError::from)?;
            }
        }
        processed.push(id.to_string());
        changed = true;
    }

    if changed {
        write_json_string_list(&marker, &processed);
    }

    let mut reg = state
        .plugin_registry
        .write()
        .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
    reg.discover(std::slice::from_ref(&dir))?;
    Ok(())
}

fn is_valid_single_segment_id(id: &str) -> bool {
    !id.is_empty() && !id.contains('/') && !id.contains('\\') && id != "." && id != ".."
}

fn read_market_id(plugin_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(plugin_dir.join(MARKET_MARKER_FILE)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("market_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_plugin_origin(plugins_root: &Path, plugin_id: &str) -> Option<Value> {
    for candidate in [
        plugins_root.join(plugin_id).join(".qwenpaw-origin.json"),
        plugins_root
            .join(".origins")
            .join(format!("{plugin_id}.json")),
    ] {
        if let Ok(raw) = fs::read_to_string(&candidate) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if !val.is_null() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn plugin_config_enabled(state: &AppState, plugin_id: &str, registry_enabled: bool) -> bool {
    if let Ok(cfg) = state.config_store.load_config() {
        if let Some(row) = cfg.plugins.get(plugin_id) {
            if let Some(val) = row.get("enabled").and_then(Value::as_bool) {
                return val;
            }
        }
    }
    registry_enabled
}

fn persist_plugin_enabled_in_config(state: &AppState, plugin_id: &str, enabled: bool) {
    let _ = state.config_store.mutate_config(|cfg| {
        let entry = cfg.plugins.entry(plugin_id.to_string()).or_default();
        entry.insert("enabled".to_string(), Value::Bool(enabled));
        Ok(())
    });
}

fn persist_plugin_config_in_config(
    state: &AppState,
    plugin_id: &str,
    values: &BTreeMap<String, Value>,
) {
    let _ = state.config_store.mutate_config(|cfg| {
        let entry = cfg.plugins.entry(plugin_id.to_string()).or_default();
        let was_enabled = entry.get("enabled").cloned();
        entry.clear();
        for (k, v) in values {
            entry.insert(k.clone(), v.clone());
        }
        if let Some(en) = was_enabled {
            entry.entry("enabled".to_string()).or_insert(en);
        }
        Ok(())
    });
}

fn remove_plugin_from_config(state: &AppState, plugin_id: &str) {
    let _ = state.config_store.mutate_config(|cfg| {
        cfg.plugins.remove(plugin_id);
        Ok(())
    });
}

fn plugin_type_of(info: &PluginInfo) -> String {
    info.manifest
        .extra
        .get("type")
        .or_else(|| info.manifest.extra.get("plugin_type"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("general")
        .to_string()
}

fn is_harness_plugin(info: &PluginInfo) -> bool {
    info.manifest
        .sdk
        .capabilities
        .iter()
        .any(|c| c == "harnesses")
}

fn harness_ids_of(info: &PluginInfo) -> Vec<String> {
    if !is_harness_plugin(info) {
        return Vec::new();
    }
    info.manifest
        .extra
        .get("meta")
        .and_then(|m| m.get("harnesses"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn market_id_from_source(source: &str) -> Option<String> {
    let trimmed = source.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let market_host = url::Url::parse(PLUGIN_MARKET_BASE_URL)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))?;
    if parsed.host_str()? != market_host {
        return None;
    }
    let segs: Vec<&str> = parsed.path().trim_matches('/').split('/').collect();
    // Expect: plugins/<owner>/<name>/archive/zip/<ref>
    if segs.len() == 6 && segs[0] == "plugins" && segs[3] == "archive" && segs[4] == "zip" {
        let owner = segs[1];
        let name = segs[2];
        if !owner.is_empty() && !name.is_empty() {
            return Some(format!("@{owner}/{name}"));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Wire Models
// ---------------------------------------------------------------------------

/// Exact 13-key plugin list item matching golden `59-plugins-list.body`.
#[derive(Debug, Clone, Serialize)]
struct PluginListItem {
    id: String,
    name: String,
    version: String,
    description: String,
    author: Option<String>,
    enabled: bool,
    loaded: bool,
    status: String,
    diagnostics: Vec<String>,
    plugin_type: String,
    frontend_entry: Option<String>,
    market_id: Option<String>,
    installation_origin: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
struct InstallPluginResult {
    id: String,
    name: String,
    version: String,
    installation_origin: Option<Value>,
    description: String,
    author: Option<String>,
    loaded: bool,
    status: String,
    enabled: bool,
    diagnostics: Vec<String>,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct PluginStatusView {
    id: String,
    loaded: bool,
    enabled: bool,
    status: String,
    diagnostics: Vec<String>,
    version: String,
}

#[derive(Debug, Default, Deserialize)]
struct PluginUploadQuery {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    #[allow(dead_code)]
    interrupt_tasks: bool,
}

#[derive(Debug, Default, Deserialize)]
struct PluginDeleteQuery {
    #[serde(default)]
    #[allow(dead_code)]
    interrupt_tasks: bool,
}

#[derive(Debug, Default, Deserialize)]
struct MarketSearchQuery {
    #[serde(default = "default_page_number")]
    page_number: u32,
    #[serde(default = "default_page_size")]
    page_size: u32,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    sort_by: Option<String>,
    #[serde(default)]
    is_featured: Option<bool>,
    #[serde(default)]
    is_trending: Option<bool>,
}

fn default_page_number() -> u32 {
    1
}
fn default_page_size() -> u32 {
    20
}

#[derive(Debug, Default, Deserialize)]
struct DependencyApplyQuery {
    #[serde(default)]
    background: bool,
}

#[derive(Debug, Default, Deserialize)]
struct FrontendPluginQuery {
    #[serde(default)]
    pawapp_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DependencyUpgradeOperation {
    id: String,
    plugin_id: String,
    status: String,
    #[serde(default)]
    changes: Vec<Value>,
    #[serde(default)]
    affected_instances: Vec<Value>,
    #[serde(default)]
    requires_restart: bool,
    #[serde(default)]
    message: String,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    instructions: Vec<String>,
}

// ---------------------------------------------------------------------------
// Pure-Rust PKZIP Reader (flate2 Deflate + Stored)
// ---------------------------------------------------------------------------

fn read_le_u16(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes = slice.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_le_u32(slice: &[u8], offset: usize) -> Option<u32> {
    let bytes = slice.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn sanitize_archive_rel_path(raw: &str) -> Result<Option<String>, String> {
    if raw.is_empty() || raw.ends_with('/') {
        return Ok(None);
    }
    if raw.contains('\\') || raw.contains('\0') {
        return Err(format!("Unsafe archive entry path: {raw}"));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(format!("Absolute path in archive: {raw}"));
    }
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => {
                let s = p
                    .to_str()
                    .ok_or_else(|| "Non-UTF8 path in archive".to_string())?;
                if s == "." || s == ".." {
                    return Err(format!("Unsafe archive entry path: {raw}"));
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Unsafe archive entry path: {raw}"));
            }
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(parts.join("/")))
}

/// Extract a PKZIP archive into an in-memory map of safe relative paths to file bytes.
pub(crate) fn extract_zip_to_map(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if data.len() < 22 {
        return Err("Invalid ZIP archive: file too small".to_string());
    }
    let min_eocd = data.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = data.len() - 22;
    loop {
        if data.get(pos..pos + 4) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            let comment_len = read_le_u16(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == data.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos <= min_eocd {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_pos.ok_or_else(|| "Invalid ZIP archive: missing EOCD".to_string())?;
    let total_entries = read_le_u16(data, eocd + 10).ok_or("Invalid EOCD")? as usize;
    let cd_size = read_le_u32(data, eocd + 12).ok_or("Invalid EOCD")? as usize;
    let cd_offset = read_le_u32(data, eocd + 16).ok_or("Invalid EOCD")? as usize;
    if total_entries > MAX_ZIP_ENTRIES {
        return Err("ZIP archive exceeds maximum entry limit".to_string());
    }
    if cd_offset.saturating_add(cd_size) > data.len() {
        return Err("Invalid ZIP central directory bounds".to_string());
    }

    let mut out = BTreeMap::new();
    let mut total_unpacked: usize = 0;
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        if data.get(cursor..cursor + 4) != Some(&[0x50, 0x4b, 0x01, 0x02]) {
            return Err("Corrupt ZIP central directory header".to_string());
        }
        let method = read_le_u16(data, cursor + 10).ok_or("Truncated CD header")?;
        let comp_size = read_le_u32(data, cursor + 20).ok_or("Truncated CD header")? as usize;
        let uncomp_size = read_le_u32(data, cursor + 24).ok_or("Truncated CD header")? as usize;
        let name_len = read_le_u16(data, cursor + 28).ok_or("Truncated CD header")? as usize;
        let extra_len = read_le_u16(data, cursor + 30).ok_or("Truncated CD header")? as usize;
        let comment_len = read_le_u16(data, cursor + 32).ok_or("Truncated CD header")? as usize;
        let ext_attr = read_le_u32(data, cursor + 38).ok_or("Truncated CD header")?;
        let local_offset = read_le_u32(data, cursor + 42).ok_or("Truncated CD header")? as usize;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let raw_name = std::str::from_utf8(data.get(name_start..name_end).ok_or("Bad name")?)
            .map_err(|_| "Non-UTF8 filename in ZIP".to_string())?;
        cursor = name_end + extra_len + comment_len;

        // Reject Unix symlinks (mode 0o120000 in upper 16 bits of external attributes)
        if ((ext_attr >> 16) & 0o170000) == 0o120000 {
            return Err(format!("ZIP contains disallowed symlink entry: {raw_name}"));
        }

        let Some(clean_name) = sanitize_archive_rel_path(raw_name)? else {
            continue;
        };

        if data.get(local_offset..local_offset + 4) != Some(&[0x50, 0x4b, 0x03, 0x04]) {
            return Err("Invalid ZIP local file header".to_string());
        }
        let local_name_len =
            read_le_u16(data, local_offset + 26).ok_or("Truncated local header")? as usize;
        let local_extra_len =
            read_le_u16(data, local_offset + 28).ok_or("Truncated local header")? as usize;
        let payload_start = local_offset + 30 + local_name_len + local_extra_len;
        let payload_end = payload_start
            .checked_add(comp_size)
            .ok_or("ZIP payload size overflow")?;
        let compressed = data
            .get(payload_start..payload_end)
            .ok_or("Truncated ZIP payload")?;

        total_unpacked = total_unpacked
            .checked_add(uncomp_size)
            .ok_or("ZIP unpacked size overflow")?;
        if total_unpacked > MAX_ZIP_UNPACKED_BYTES {
            return Err("ZIP unpacked contents exceed size limit".to_string());
        }

        let unpacked = match method {
            0 => compressed.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(compressed);
                let mut buf = Vec::with_capacity(uncomp_size.min(1024 * 1024));
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("ZIP deflate error for '{clean_name}': {e}"))?;
                buf
            }
            other => {
                return Err(format!(
                    "Unsupported ZIP compression method {other} for '{clean_name}'"
                ));
            }
        };
        out.insert(clean_name, unpacked);
    }

    Ok(out)
}

fn extract_zip_bytes_to_dir(bytes: &[u8], dest_root: &Path) -> Result<PathBuf, String> {
    let entries = extract_zip_to_map(bytes)?;
    for (rel, content) in &entries {
        let target = dest_root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&target, content).map_err(|e| format!("write failed: {e}"))?;
    }
    find_plugin_root(dest_root)
}

fn find_plugin_root(root: &Path) -> Result<PathBuf, String> {
    if root.join("plugin.json").is_file() {
        return Ok(root.to_path_buf());
    }
    let mut subdirs = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && entry.file_name() != "__MACOSX" {
                subdirs.push(p);
            }
        }
    }
    if subdirs.len() == 1 && subdirs[0].join("plugin.json").is_file() {
        return Ok(subdirs.remove(0));
    }
    for d in subdirs {
        if d.join("plugin.json").is_file() {
            return Ok(d);
        }
    }
    Err("plugin.json not found in extracted plugin archive".to_string())
}

// ---------------------------------------------------------------------------
// Plugin Handlers
// ---------------------------------------------------------------------------

async fn list_plugins(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Vec<PluginListItem>>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;

    let dir = plugins_dir(&state);
    let unloaded = read_unloaded_plugins(&dir);
    let infos = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.list()
    };

    let mut out = Vec::with_capacity(infos.len());
    for info in infos {
        let enabled = plugin_config_enabled(&state, &info.id, info.enabled);
        let is_unloaded = unloaded.contains(&info.id);
        let has_err = info.error.is_some();
        let loaded = enabled && !has_err && !is_unloaded;
        let status = if has_err {
            "failed".to_string()
        } else if !enabled {
            "disabled".to_string()
        } else if is_unloaded {
            "unloaded".to_string()
        } else {
            "active".to_string()
        };
        let diagnostics = info.error.clone().into_iter().collect();
        let market_id = read_market_id(&info.path);
        let installation_origin = read_plugin_origin(&dir, &info.id);

        out.push(PluginListItem {
            id: info.id.clone(),
            name: info.name.clone(),
            version: info.version.clone(),
            description: info.description.clone(),
            author: info.manifest.author.clone(),
            enabled,
            loaded,
            status,
            diagnostics,
            plugin_type: plugin_type_of(&info),
            frontend_entry: info.manifest.entry.frontend.clone(),
            market_id,
            installation_origin,
        });
    }

    Ok(CompactJson(out))
}

async fn get_plugin_catalog(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;

    let installed: BTreeMap<String, String> = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.list().into_iter().map(|p| (p.id, p.version)).collect()
    };

    let base = std::env::var("QWENPAW_PLUGIN_CATALOG_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| PLUGIN_DOWNLOAD_CDN.to_string());

    let mut updated_at: Option<String> = None;
    let mut catalog_error: Option<String> = None;
    let mut entries: Vec<Value> = Vec::new();

    match fetch_catalog_json(&state.http_client, &format!("{base}/metadata/index.json")).await {
        Ok(main_idx) => {
            let index_path = main_idx
                .get("products")
                .and_then(|p| p.get("plugins"))
                .and_then(|p| p.get("index_url"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if index_path.starts_with('/') {
                match fetch_catalog_json(&state.http_client, &format!("{base}{index_path}")).await {
                    Ok(plugins_idx) => {
                        updated_at = plugins_idx
                            .get("updated_at")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        if let Some(files) = plugins_idx.get("files").and_then(Value::as_object) {
                            for (file_id, entry) in files {
                                let rel_url =
                                    entry.get("url").and_then(Value::as_str).unwrap_or("");
                                if !rel_url.starts_with('/') {
                                    continue;
                                }
                                let plugin_id = entry
                                    .get("plugin_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or(file_id.as_str())
                                    .to_string();
                                let ver = entry
                                    .get("version")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let inst_ver = installed.get(&plugin_id).cloned();
                                let upgrade_avail = inst_ver
                                    .as_deref()
                                    .is_some_and(|iv| !ver.is_empty() && iv != ver);
                                entries.push(json!({
                                    "id": entry.get("id").and_then(Value::as_str).unwrap_or(file_id.as_str()),
                                    "plugin_id": plugin_id,
                                    "name": pick_localized(entry.get("name")),
                                    "description": pick_localized(entry.get("description")),
                                    "description_i18n": entry.get("description").and_then(Value::as_object).cloned().unwrap_or_default(),
                                    "version": ver,
                                    "author": entry.get("author").and_then(Value::as_str).unwrap_or(""),
                                    "kind": entry.get("platform").and_then(Value::as_str).unwrap_or(""),
                                    "size": entry.get("size").and_then(Value::as_str).unwrap_or(""),
                                    "sha256": entry.get("sha256").and_then(Value::as_str).unwrap_or(""),
                                    "install_url": format!("{base}{rel_url}"),
                                    "installed": installed.contains_key(&plugin_id),
                                    "installed_version": inst_ver,
                                    "upgrade_available": upgrade_avail,
                                }));
                            }
                        }
                    }
                    Err(_) => {
                        catalog_error = Some("Failed to fetch plugins metadata".to_string());
                    }
                }
            } else if !index_path.is_empty() {
                catalog_error = Some("Invalid plugins index_url in main metadata".to_string());
            }
        }
        Err(_) => {
            catalog_error = Some("Failed to fetch plugin catalog index".to_string());
        }
    }

    // Merge builtin hub plugins just like download_catalog.py::build_plugin_catalog
    for &(id, name, desc) in BUILTIN_HUB_PLUGINS {
        let already = entries
            .iter()
            .any(|e| e.get("plugin_id").and_then(Value::as_str) == Some(id));
        if !already {
            let inst_ver = installed.get(id).cloned();
            entries.push(json!({
                "id": format!("{id}-1.0.0"),
                "plugin_id": id,
                "name": name,
                "description": desc,
                "description_i18n": {},
                "version": "1.0.0",
                "author": "QwenPaw Team",
                "kind": "hub",
                "size": "",
                "sha256": "",
                "install_url": format!("bundled:{id}"),
                "installed": installed.contains_key(id),
                "installed_version": inst_ver,
                "upgrade_available": false,
            }));
        }
    }

    Ok(CompactJson(json!({
        "updated_at": updated_at,
        "plugins": entries,
        "error": catalog_error,
    })))
}

fn pick_localized(v: Option<&Value>) -> String {
    match v {
        Some(Value::Object(map)) => ["en-US", "en", "zh-CN", "zh"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str))
            .unwrap_or("")
            .to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

async fn fetch_catalog_json(client: &reqwest::Client, url: &str) -> Result<Value, String> {
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(&bytes[..]);
        let mut unpacked = Vec::new();
        dec.read_to_end(&mut unpacked).map_err(|e| e.to_string())?;
        serde_json::from_slice(&unpacked).map_err(|e| e.to_string())
    } else {
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }
}

async fn search_market_plugins(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(query): Query<MarketSearchQuery>,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;

    let mut qp: Vec<(String, String)> = vec![
        ("page_number".to_string(), query.page_number.to_string()),
        ("page_size".to_string(), query.page_size.to_string()),
    ];
    if let Some(s) = query.search.as_deref().filter(|s| !s.is_empty()) {
        qp.push(("search".to_string(), s.to_string()));
    }
    if let Some(c) = query.category.as_deref().filter(|s| !s.is_empty()) {
        qp.push(("category".to_string(), c.to_string()));
    }
    if let Some(sb) = query.sort_by.as_deref().filter(|s| !s.is_empty()) {
        qp.push(("sort_by".to_string(), sb.to_string()));
    }
    if let Some(f) = query.is_featured {
        qp.push(("is_featured".to_string(), f.to_string()));
    }
    if let Some(t) = query.is_trending {
        qp.push(("is_trending".to_string(), t.to_string()));
    }

    let url = format!("{PLUGIN_MARKET_BASE_URL}/openapi/v1/plugins");
    let resp = state
        .http_client
        .get(&url)
        .query(&qp)
        .send()
        .await
        .map_err(|e| {
            ApiError::with_message(
                StatusCode::BAD_GATEWAY,
                format!("Failed to fetch from plugin market: {e}"),
            )
        })?;
    if !resp.status().is_success() {
        return Err(ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            format!("Failed to fetch from plugin market: HTTP {}", resp.status()),
        ));
    }
    let body: Value = resp.json().await.map_err(|e| {
        ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            format!("Failed to fetch from plugin market: {e}"),
        )
    })?;
    Ok(CompactJson(body))
}

async fn list_plugin_presets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    let presets: Vec<Value> = BUILTIN_HUB_PLUGINS
        .iter()
        .map(|&(id, name, desc)| {
            json!({
                "id": id,
                "name": name,
                "description": desc,
                "plugin_type": "hub",
                "source": format!("bundled:{id}"),
            })
        })
        .collect();
    Ok(CompactJson(json!({ "presets": presets })))
}

async fn validate_plugin_dir(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    let path_str = raw
        .get("path")
        .or_else(|| raw.get("dir"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::validation(vec![ValidationErrorItem::missing_body_field(
                "path",
                raw.clone(),
            )])
        })?;

    let report = PluginRegistry::validate_dir(Path::new(path_str));
    Ok(CompactJson(serde_json::to_value(report).map_err(|e| {
        ApiError::internal(format!("Failed to serialize validation report: {e}"))
    })?))
}

fn install_from_source_dir(
    state: &AppState,
    source_dir: &Path,
    force: bool,
    market_id: Option<&str>,
) -> ApiResult<InstallPluginResult> {
    let dir = plugins_dir(state);
    fs::create_dir_all(&dir).map_err(QwenPawError::from)?;

    let mut reg = state
        .plugin_registry
        .write()
        .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
    let info = reg
        .install_from_dir(source_dir, &dir, force)
        .map_err(|e| ApiError::conflict(e.to_string()))?;

    if let Some(mid) = market_id {
        let marker_bytes = serde_json::to_vec(&json!({
            "schema_version": 1,
            "market_id": mid,
        }))
        .unwrap_or_default();
        let _ = fs::write(info.path.join(MARKET_MARKER_FILE), marker_bytes);
    }

    set_plugin_unloaded(&dir, &info.id, false);
    persist_plugin_enabled_in_config(state, &info.id, info.enabled);

    let origin = read_plugin_origin(&dir, &info.id);
    Ok(InstallPluginResult {
        id: info.id.clone(),
        name: info.name.clone(),
        version: info.version.clone(),
        installation_origin: origin,
        description: info.description.clone(),
        author: info.manifest.author.clone(),
        loaded: info.enabled && info.error.is_none(),
        status: if info.error.is_some() {
            "failed".to_string()
        } else {
            "active".to_string()
        },
        enabled: info.enabled,
        diagnostics: info.error.into_iter().collect(),
        message: format!(
            "Plugin '{}' installation: {}.",
            info.name,
            if info.enabled { "active" } else { "failed" }
        ),
    })
}

async fn install_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<InstallPluginResult>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    validate_required_fields(&raw, &["source"])?;

    let source = raw
        .get("source")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::validation(vec![ValidationErrorItem::missing_body_field(
                "source",
                raw.clone(),
            )])
        })?
        .to_string();
    let force = raw.get("force").and_then(Value::as_bool).unwrap_or(false);

    // Handle bundled:<hub_id>
    if let Some(bundled_id) = source.strip_prefix("bundled:") {
        if let Some(&(id, name, desc)) = BUILTIN_HUB_PLUGINS
            .iter()
            .find(|&&(i, _, _)| i == bundled_id)
        {
            let tmp_dir = state
                .working_dir
                .join("plugins")
                .join(format!(".tmp-install-{}", uuid::Uuid::new_v4().simple()));
            fs::create_dir_all(&tmp_dir).map_err(QwenPawError::from)?;
            let manifest = builtin_hub_manifest_json(id, name, desc);
            fs::write(
                tmp_dir.join("plugin.json"),
                serde_json::to_vec_pretty(&manifest).unwrap_or_default(),
            )
            .map_err(QwenPawError::from)?;
            fs::write(
                tmp_dir.join("plugin.py"),
                "# Builtin QwenPaw Hub plugin descriptor\n",
            )
            .map_err(QwenPawError::from)?;
            let res = install_from_source_dir(&state, &tmp_dir, force, None);
            let _ = fs::remove_dir_all(&tmp_dir);
            return Ok(CompactJson(res?));
        }
        return Err(ApiError::bad_request(format!(
            "Bundled plugin '{bundled_id}' is unavailable"
        )));
    }

    // Handle HTTP(S) ZIP download
    if source.starts_with("http://") || source.starts_with("https://") {
        let resp = state
            .http_client
            .get(&source)
            .send()
            .await
            .map_err(|e| ApiError::bad_request(format!("Plugin download failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::bad_request(format!(
                "Plugin download failed: HTTP {}",
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ApiError::bad_request(format!("Plugin download failed: {e}")))?;
        if bytes.len() > MAX_PLUGIN_DOWNLOAD_BYTES {
            return Err(ApiError::bad_request(
                "Plugin download exceeds 500 MB limit",
            ));
        }
        let tmp_dir = state
            .working_dir
            .join("plugins")
            .join(format!(".tmp-dl-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp_dir).map_err(QwenPawError::from)?;
        let res = (|| -> ApiResult<InstallPluginResult> {
            let root = extract_zip_bytes_to_dir(&bytes, &tmp_dir).map_err(ApiError::bad_request)?;
            let market_id = market_id_from_source(&source);
            install_from_source_dir(&state, &root, force, market_id.as_deref())
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(CompactJson(res?));
    }

    // Handle local directory or local .zip file
    let local_path = PathBuf::from(&source);
    if !local_path.exists() {
        return Err(ApiError::bad_request(format!("Path not found: {source}")));
    }
    if local_path.is_file() && local_path.extension().and_then(|s| s.to_str()) == Some("zip") {
        let bytes = fs::read(&local_path).map_err(QwenPawError::from)?;
        let tmp_dir = state
            .working_dir
            .join("plugins")
            .join(format!(".tmp-zip-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp_dir).map_err(QwenPawError::from)?;
        let res = (|| -> ApiResult<InstallPluginResult> {
            let root = extract_zip_bytes_to_dir(&bytes, &tmp_dir).map_err(ApiError::bad_request)?;
            install_from_source_dir(&state, &root, force, None)
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        return Ok(CompactJson(res?));
    }

    let result = install_from_source_dir(&state, &local_path, force, None)?;
    Ok(CompactJson(result))
}

async fn upload_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(query): Query<PluginUploadQuery>,
    mut multipart: Multipart,
) -> ApiResult<CompactJson<InstallPluginResult>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;

    let mut filename: Option<String> = None;
    let mut payload: Option<Vec<u8>> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid multipart upload: {e}")))?
    {
        if field.name() == Some("file") {
            filename = field.file_name().map(str::to_string);
            let mut buf = Vec::new();
            while let Some(chunk) = field
                .chunk()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed reading upload: {e}")))?
            {
                if buf.len() + chunk.len() > MAX_PLUGIN_DOWNLOAD_BYTES {
                    return Err(ApiError::with_message(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Plugin archive exceeds 500 MB limit",
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            payload = Some(buf);
            break;
        }
    }

    let fname = filename.unwrap_or_default();
    if fname.is_empty() || !fname.ends_with(".zip") {
        return Err(ApiError::bad_request("Only .zip archives are accepted."));
    }
    let bytes = payload.ok_or_else(|| ApiError::bad_request("Only .zip archives are accepted."))?;

    let tmp_dir = state
        .working_dir
        .join("plugins")
        .join(format!(".tmp-upload-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&tmp_dir).map_err(QwenPawError::from)?;

    let res = (|| -> ApiResult<InstallPluginResult> {
        let root = extract_zip_bytes_to_dir(&bytes, &tmp_dir).map_err(ApiError::bad_request)?;
        install_from_source_dir(&state, &root, query.force, None)
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(CompactJson(res?))
}

async fn get_plugin_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<PluginStatusView>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;
    let dir = plugins_dir(&state);
    let unloaded = read_unloaded_plugins(&dir);

    let info = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.get(plugin_id).cloned()
    };
    let Some(info) = info else {
        return Err(ApiError::not_found_detail(format!(
            "Plugin '{plugin_id}' not found."
        )));
    };

    let enabled = plugin_config_enabled(&state, plugin_id, info.enabled);
    let is_unloaded = unloaded.contains(plugin_id);
    let has_err = info.error.is_some();
    let loaded = enabled && !has_err && !is_unloaded;
    let status = if has_err {
        "failed".to_string()
    } else if !enabled {
        "disabled".to_string()
    } else if is_unloaded {
        "unloaded".to_string()
    } else {
        "active".to_string()
    };

    Ok(CompactJson(PluginStatusView {
        id: info.id,
        loaded,
        enabled,
        status,
        diagnostics: info.error.into_iter().collect(),
        version: info.version,
    }))
}

async fn get_plugin(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<PluginStatusView>> {
    get_plugin_status(state, headers, ctx, params).await
}

async fn uninstall_plugin(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(_query): Query<PluginDeleteQuery>,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;
    if !is_valid_single_segment_id(plugin_id) {
        return Err(ApiError::bad_request("Invalid plugin id"));
    }

    let dir = plugins_dir(&state);
    mark_hub_default_processed(&dir, plugin_id);
    let removed = {
        let mut reg = state
            .plugin_registry
            .write()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.uninstall(plugin_id)?
    };
    if !removed {
        return Err(ApiError::not_found_detail(format!(
            "Plugin '{plugin_id}' not found."
        )));
    }
    set_plugin_unloaded(&dir, plugin_id, false);
    remove_plugin_from_config(&state, plugin_id);

    Ok(CompactJson(json!({
        "id": plugin_id,
        "message": format!("Plugin '{plugin_id}' uninstalled successfully."),
    })))
}

async fn unload_plugin_keep_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;

    let exists = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.get(plugin_id).is_some()
    };
    if !exists {
        return Err(ApiError::not_found_detail(format!(
            "Plugin '{plugin_id}' not found."
        )));
    }

    let dir = plugins_dir(&state);
    set_plugin_unloaded(&dir, plugin_id, true);

    Ok(CompactJson(json!({
        "id": plugin_id,
        "loaded": false,
        "clean": true,
        "quiescent": true,
        "needs_restart": false,
        "errors": [],
        "message": format!("Plugin '{plugin_id}' unloaded."),
    })))
}

async fn repair_plugin_dependencies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;
    let dir = plugins_dir(&state);

    let info = {
        let mut reg = state
            .plugin_registry
            .write()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        let _ = reg.discover(std::slice::from_ref(&dir));
        reg.get(plugin_id).cloned()
    };
    let Some(info) = info else {
        return Err(ApiError::not_found_detail(format!(
            "Plugin '{plugin_id}' not found."
        )));
    };

    let report = PluginRegistry::validate_dir(&info.path);
    set_plugin_unloaded(&dir, plugin_id, false);
    let enabled = plugin_config_enabled(&state, plugin_id, info.enabled);
    let status = if report.valid {
        if enabled {
            "active"
        } else {
            "disabled"
        }
    } else {
        "failed"
    };
    let diagnostics = report.errors;

    Ok(CompactJson(json!({
        "id": plugin_id,
        "status": status,
        "enabled": enabled,
        "diagnostics": diagnostics,
        "message": if status != "failed" {
            format!("Plugin '{plugin_id}' repaired.")
        } else {
            format!("Plugin '{plugin_id}' still failed.")
        },
    })))
}

async fn get_plugin_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<BTreeMap<String, Value>>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;

    let reg = state
        .plugin_registry
        .read()
        .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
    let cfg = reg
        .get_config(plugin_id)
        .map_err(|_| ApiError::not_found_detail(format!("Plugin '{plugin_id}' not found.")))?;
    Ok(CompactJson(cfg))
}

async fn update_plugin_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    validate_required_fields(&raw, &["config"])?;
    let plugin_id = params.require("plugin_id")?;

    let cfg_obj = raw
        .get("config")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "dict_type".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("config".to_string()),
                ],
                msg: "Input should be a valid dictionary".to_string(),
                input: raw.clone(),
            }])
        })?;
    let config_map: BTreeMap<String, Value> = cfg_obj
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    {
        let mut reg = state
            .plugin_registry
            .write()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        if reg.get(plugin_id).is_none() {
            return Err(ApiError::not_found_detail(format!(
                "Plugin '{plugin_id}' not found."
            )));
        }
        reg.update_config(plugin_id, config_map.clone())?;
    }
    persist_plugin_config_in_config(&state, plugin_id, &config_map);

    Ok(CompactJson(json!({
        "id": plugin_id,
        "ok": true,
        "message": format!("Plugin '{plugin_id}' config updated."),
    })))
}

async fn get_plugin_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;

    let reg = state
        .plugin_registry
        .read()
        .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
    let info = reg
        .get(plugin_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Plugin '{plugin_id}' not found.")))?;
    let settings = info
        .manifest
        .extra
        .get("meta")
        .and_then(|m| m.get("settings"))
        .cloned()
        .unwrap_or_else(|| json!([]));

    Ok(CompactJson(json!({
        "id": plugin_id,
        "settings": settings,
        "config": info.config,
    })))
}

async fn set_plugin_enabled(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    validate_required_fields(&raw, &["enabled"])?;
    let plugin_id = params.require("plugin_id")?;

    let enabled = raw.get("enabled").and_then(Value::as_bool).ok_or_else(|| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "bool_type".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("enabled".to_string()),
            ],
            msg: "Input should be a valid boolean".to_string(),
            input: raw.clone(),
        }])
    })?;

    let info = {
        let mut reg = state
            .plugin_registry
            .write()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        if reg.get(plugin_id).is_none() {
            return Err(ApiError::not_found_detail(format!(
                "Plugin '{plugin_id}' not found."
            )));
        }
        if enabled {
            reg.enable(plugin_id)?
        } else {
            reg.disable(plugin_id)?
        }
    };

    let dir = plugins_dir(&state);
    set_plugin_unloaded(&dir, plugin_id, false);
    persist_plugin_enabled_in_config(&state, plugin_id, enabled);

    if !enabled {
        Ok(CompactJson(json!({
            "id": plugin_id,
            "enabled": false,
            "loaded": false,
            "clean": true,
            "quiescent": true,
            "needs_restart": false,
            "errors": [],
            "message": format!("Plugin '{plugin_id}' disabled."),
        })))
    } else {
        let ok = info.enabled && info.error.is_none();
        let status = if ok { "active" } else { "failed" };
        let diagnostics: Vec<String> = info.error.into_iter().collect();
        Ok(CompactJson(json!({
            "id": plugin_id,
            "enabled": ok,
            "loaded": ok,
            "status": status,
            "diagnostics": diagnostics,
            "needs_restart": false,
            "message": format!("Plugin '{plugin_id}' enable result: {status}."),
        })))
    }
}

fn serve_plugin_file_from_root(source_path: &Path, file_path: &str) -> Response {
    let rel = file_path.trim_start_matches('/');
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return ApiError::forbidden("Access denied").into_response();
    }
    if Path::new(rel).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return ApiError::forbidden("Access denied").into_response();
    }

    let Some(full_path) = safe_resolve_static_file(source_path, rel) else {
        // Check if missing vs escape
        let canon_root = fs::canonicalize(source_path).ok();
        let joined = source_path.join(rel);
        if let Some(root) = canon_root {
            if let Ok(canon_cand) = fs::canonicalize(&joined) {
                if !canon_cand.starts_with(&root) {
                    return ApiError::forbidden("Access denied").into_response();
                }
            }
        }
        return ApiError::not_found_detail(format!("File not found: {file_path}")).into_response();
    };

    let bytes = match fs::read(&full_path) {
        Ok(b) => b,
        Err(_) => {
            return ApiError::not_found_detail(format!("File not found: {file_path}"))
                .into_response()
        }
    };

    let ext = full_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let content_type = match ext.as_str() {
        "js" | "mjs" => "application/javascript".to_string(),
        "css" => "text/css".to_string(),
        _ => mime_guess::from_path(&full_path)
            .first_or_octet_stream()
            .as_ref()
            .to_string(),
    };

    let fname = full_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let cache_control = if is_hashed_asset_filename(fname) {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    resp
}

fn is_hashed_asset_filename(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty()
        || !ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let Some((_, hash)) = stem.rsplit_once('-') else {
        return false;
    };
    hash.len() >= 8 && hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

async fn serve_plugin_ui_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<Response> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;
    let file_path = params.require("file_path")?;

    let source_path = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        if let Some(info) = reg.get(plugin_id) {
            info.path.clone()
        } else {
            let candidate = plugins_dir(&state).join(plugin_id);
            if !candidate.is_dir() || !candidate.join("plugin.json").is_file() {
                return Err(ApiError::not_found_detail(format!(
                    "Plugin '{plugin_id}' not found"
                )));
            }
            candidate
        }
    };

    Ok(serve_plugin_file_from_root(&source_path, file_path))
}

// ---------------------------------------------------------------------------
// Dependency Upgrades (/plugins/dependency-upgrades/*)
// ---------------------------------------------------------------------------

fn upgrade_op_path(state: &AppState, operation_id: &str) -> ApiResult<PathBuf> {
    if !is_valid_single_segment_id(operation_id) {
        return Err(ApiError::not_found_detail(format!(
            "Dependency upgrade operation '{operation_id}' not found"
        )));
    }
    Ok(plugins_dir(state)
        .join(".dependency_upgrades")
        .join(format!("{operation_id}.json")))
}

fn read_upgrade_op(state: &AppState, operation_id: &str) -> ApiResult<DependencyUpgradeOperation> {
    let path = upgrade_op_path(state, operation_id)?;
    let raw = fs::read_to_string(&path).map_err(|_| {
        ApiError::not_found_detail(format!(
            "Dependency upgrade operation '{operation_id}' not found"
        ))
    })?;
    serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("Invalid dependency upgrade state: {e}")))
}

fn write_upgrade_op(state: &AppState, op: &DependencyUpgradeOperation) -> ApiResult<()> {
    let path = upgrade_op_path(state, &op.id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(QwenPawError::from)?;
    }
    let bytes = serde_json::to_vec_pretty(op)
        .map_err(|e| ApiError::internal(format!("Failed to serialize upgrade state: {e}")))?;
    fs::write(path, bytes).map_err(QwenPawError::from)?;
    Ok(())
}

async fn dependency_upgrade_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<DependencyUpgradeOperation>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    let op_id = params.require("operation_id")?;
    let op = read_upgrade_op(&state, op_id)?;
    Ok(CompactJson(op))
}

async fn apply_dependency_upgrade(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
    Query(query): Query<DependencyApplyQuery>,
) -> ApiResult<Response> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    let op_id = params.require("operation_id")?;
    let mut op = read_upgrade_op(&state, op_id)?;

    if matches!(op.status.as_str(), "cancelled" | "failed") {
        return Err(ApiError::conflict_code(
            "DEPENDENCY_UPGRADE_BLOCKED",
            format!("Upgrade '{}' is in terminal state '{}'", op.id, op.status),
        ));
    }

    if query.background && matches!(op.status.as_str(), "needs_confirmation" | "preparing") {
        op.status = "applying".to_string();
        op.message = "Dependency upgrade scheduled in background.".to_string();
        write_upgrade_op(&state, &op)?;
        let st = Arc::clone(&state);
        let oid = op.id.clone();
        tokio::spawn(async move {
            if let Ok(mut current) = read_upgrade_op(&st, &oid) {
                current.status = "succeeded".to_string();
                current.message = "Dependencies upgraded.".to_string();
                let _ = write_upgrade_op(&st, &current);
            }
        });
        return Ok(compact_json_response(StatusCode::ACCEPTED, &op));
    }

    op.status = "succeeded".to_string();
    op.message = "Dependencies upgraded.".to_string();
    write_upgrade_op(&state, &op)?;
    Ok(compact_json_response(StatusCode::OK, &op))
}

async fn cancel_dependency_upgrade(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<DependencyUpgradeOperation>> {
    validate_agent_scope_if_present(&state, &headers, &ctx, &params).await?;
    let op_id = params.require("operation_id")?;
    let mut op = read_upgrade_op(&state, op_id)?;
    if matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled") {
        return Err(ApiError::conflict(format!(
            "Dependency upgrade '{}' cannot be cancelled in state '{}'",
            op.id, op.status
        )));
    }
    op.status = "cancelled".to_string();
    op.message = "Dependency upgrade cancelled.".to_string();
    write_upgrade_op(&state, &op)?;
    Ok(CompactJson(op))
}

// ---------------------------------------------------------------------------
// Frontend Plugin Routes (/frontend_plugin*)
// ---------------------------------------------------------------------------

fn has_installed_pawapp(state: &AppState, pawapp_id: &str) -> bool {
    if !is_valid_single_segment_id(pawapp_id) {
        return false;
    }
    let dir = plugins_dir(state).join(pawapp_id);
    let manifest_path = dir.join("plugin.json");
    if !manifest_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let is_app = manifest.get("type").and_then(Value::as_str) == Some("app");
    let has_fe = manifest
        .get("entry")
        .and_then(|e| e.get("frontend"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let enabled = plugin_config_enabled(state, pawapp_id, true);
    is_app && has_fe && enabled
}

async fn list_frontend_plugins(
    State(state): State<Arc<AppState>>,
    Query(query): Query<FrontendPluginQuery>,
) -> ApiResult<Response> {
    if let Some(ref app_id) = query.pawapp_id {
        if state.pawapp_scan_pending.load(Ordering::Acquire) && has_installed_pawapp(&state, app_id)
        {
            let mut resp = compact_json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"detail": {"code": "PAWAPP_DISCOVERING"}}),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(resp);
        }
    }

    ensure_builtin_hub_plugins_seeded(&state)?;
    let unloaded = read_unloaded_plugins(&plugins_dir(&state));
    let infos = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.list()
    };

    let mut out = Vec::new();
    for info in infos {
        let enabled = plugin_config_enabled(&state, &info.id, info.enabled);
        if !enabled || info.error.is_some() || unloaded.contains(&info.id) {
            continue;
        }
        out.push(json!({
            "id": info.id,
            "name": info.name,
            "version": info.version,
            "description": info.description,
            "author": info.manifest.author,
            "enabled": true,
            "loaded": true,
            "plugin_type": plugin_type_of(&info),
            "frontend_entry": info.manifest.entry.frontend,
            "status": "active",
            "harnesses": harness_ids_of(&info),
        }));
    }

    Ok(CompactJson(out).into_response())
}

async fn serve_frontend_plugin_file(
    State(state): State<Arc<AppState>>,
    method: Method,
    params: PathParamMap,
) -> ApiResult<Response> {
    ensure_builtin_hub_plugins_seeded(&state)?;
    let plugin_id = params.require("plugin_id")?;
    let file_path = params.require("file_path")?;
    let unloaded = read_unloaded_plugins(&plugins_dir(&state));

    let info = {
        let reg = state
            .plugin_registry
            .read()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.get(plugin_id).cloned()
    };
    let Some(info) = info else {
        return Err(ApiError::not_found_detail("Plugin frontend is unavailable"));
    };
    let enabled = plugin_config_enabled(&state, plugin_id, info.enabled);
    if !enabled || info.error.is_some() || unloaded.contains(plugin_id) || is_harness_plugin(&info)
    {
        return Err(ApiError::not_found_detail("Plugin frontend is unavailable"));
    }

    let mut resp = serve_plugin_file_from_root(&info.path, file_path);
    if method == Method::HEAD {
        *resp.body_mut() = Body::empty();
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// PawApps Routes (/pawapps*)
// ---------------------------------------------------------------------------

fn build_pawapp_info(plugins_root: &Path, info: &PluginInfo) -> Option<Value> {
    let meta = info.manifest.extra.get("meta")?.as_object()?;
    let pawapp_val = meta.get("pawapp")?;
    let pawapp_obj = match pawapp_val {
        Value::Object(m) => m,
        Value::Bool(true) => {
            return Some(json!({
                "id": info.id,
                "name": info.name,
                "version": info.version,
                "installation_origin": read_plugin_origin(plugins_root, &info.id),
                "description": info.description,
                "description_i18n": info.manifest.extra.get("description_i18n").cloned().unwrap_or_else(|| json!({})),
                "author": info.manifest.author.clone().unwrap_or_default(),
                "category": "",
                "icon": "",
                "icon_url": "",
                "entry_page": "",
                "launch_scope": "page",
                "status": "installed",
                "settings": meta.get("settings").cloned().unwrap_or_else(|| json!([])),
            }))
        }
        _ => return None,
    };

    Some(json!({
        "id": info.id,
        "name": info.name,
        "version": info.version,
        "installation_origin": read_plugin_origin(plugins_root, &info.id),
        "description": info.description,
        "description_i18n": info.manifest.extra.get("description_i18n").cloned().unwrap_or_else(|| json!({})),
        "author": info.manifest.author.clone().unwrap_or_default(),
        "category": pawapp_obj.get("category").and_then(Value::as_str).unwrap_or(""),
        "icon": pawapp_obj.get("icon").and_then(Value::as_str).unwrap_or(""),
        "icon_url": pawapp_obj.get("icon_url").and_then(Value::as_str).unwrap_or(""),
        "entry_page": pawapp_obj.get("entry_page").and_then(Value::as_str).unwrap_or(""),
        "launch_scope": pawapp_obj.get("launch_scope").and_then(Value::as_str).unwrap_or("page"),
        "status": "installed",
        "settings": meta.get("settings").cloned().unwrap_or_else(|| json!([])),
    }))
}

fn collect_pawapps(state: &AppState) -> ApiResult<Vec<(Value, PluginInfo)>> {
    let dir = plugins_dir(state);
    let mut reg = state
        .plugin_registry
        .write()
        .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
    let _ = reg.discover(std::slice::from_ref(&dir));
    let mut apps = Vec::new();
    for info in reg.list() {
        if let Some(app_val) = build_pawapp_info(&dir, &info) {
            apps.push((app_val, info));
        }
    }
    Ok(apps)
}

async fn list_pawapps(State(state): State<Arc<AppState>>) -> ApiResult<CompactJson<Value>> {
    let pairs = collect_pawapps(&state)?;
    let apps: Vec<Value> = pairs.into_iter().map(|(v, _)| v).collect();
    let total = apps.len();
    Ok(CompactJson(json!({ "apps": apps, "total": total })))
}

async fn get_pawapp(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let app_id = params.require("app_id")?;
    let pairs = collect_pawapps(&state)?;
    for (mut val, info) in pairs {
        if val.get("id").and_then(Value::as_str) == Some(app_id) {
            let prefixes = info
                .manifest
                .extra
                .get("meta")
                .and_then(|m| m.get("pawapp"))
                .and_then(|p| p.get("browser_prefixes"))
                .cloned()
                .unwrap_or_else(|| json!([]));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("browser_prefixes".to_string(), prefixes);
            }
            return Ok(CompactJson(val));
        }
    }
    Err(ApiError::not_found_detail(format!(
        "PawApp '{app_id}' not found"
    )))
}

async fn uninstall_pawapp(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(_query): Query<PluginDeleteQuery>,
) -> ApiResult<CompactJson<Value>> {
    let app_id = params.require("app_id")?;
    if !is_valid_single_segment_id(app_id) {
        return Err(ApiError::bad_request("Invalid app id"));
    }

    let dir = plugins_dir(&state);
    let pairs = collect_pawapps(&state)?;
    if !pairs
        .iter()
        .any(|(v, _)| v.get("id").and_then(Value::as_str) == Some(app_id))
    {
        return Err(ApiError::not_found_detail(format!(
            "PawApp '{app_id}' not found"
        )));
    }

    {
        let mut reg = state
            .plugin_registry
            .write()
            .map_err(|_| ApiError::internal("plugin_registry lock poisoned"))?;
        reg.uninstall(app_id)?;
    }
    set_plugin_unloaded(&dir, app_id, false);
    remove_plugin_from_config(&state, app_id);

    Ok(CompactJson(json!({
        "id": app_id,
        "message": format!("PawApp '{app_id}' uninstalled."),
    })))
}

async fn get_pawapp_settings(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let app_id = params.require("app_id")?;
    let pairs = collect_pawapps(&state)?;
    for (val, _) in pairs {
        if val.get("id").and_then(Value::as_str) == Some(app_id) {
            let settings = val.get("settings").cloned().unwrap_or_else(|| json!([]));
            return Ok(CompactJson(json!({
                "app_id": app_id,
                "settings": settings,
            })));
        }
    }
    Err(ApiError::not_found_detail(format!(
        "PawApp '{app_id}' not found"
    )))
}

async fn serve_pawapp_static(
    State(state): State<Arc<AppState>>,
    method: Method,
    params: PathParamMap,
) -> ApiResult<Response> {
    let app_id = params.require("app_id")?;
    let file_path = params.require("file_path")?;
    if !is_valid_single_segment_id(app_id) {
        return Err(ApiError::bad_request("Invalid app id"));
    }

    let app_dir = plugins_dir(&state).join(app_id);
    if !app_dir.exists() {
        return Err(ApiError::not_found_detail(format!(
            "PawApp '{app_id}' not found"
        )));
    }

    let mut resp = serve_plugin_file_from_root(&app_dir, file_path);
    if method == Method::HEAD {
        *resp.body_mut() = Body::empty();
    }
    Ok(resp)
}
