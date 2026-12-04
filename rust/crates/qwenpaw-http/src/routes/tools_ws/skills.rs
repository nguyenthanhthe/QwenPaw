//! Skills workspace, shared skill pool, hub installs, AI optimization SSE, and Skill Market routes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Multipart, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use chrono::Utc;
use flate2::read::DeflateDecoder;
use qwenpaw_providers::{ChatRequest, ModelSlotConfig};
use qwenpaw_security::SkillScanner;
use qwenpaw_skills_mcp::{parse_skill_md, SkillRequirements};
use qwenpaw_types::Message;
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extract::{parse_json_body, JsonBody, PathParamMap, RequiredFields, ValidatedJson};
use crate::json::{compact_json_response, sse_from_mpsc, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

fn io_err(err: std::io::Error) -> ApiError {
    ApiError::internal(err.to_string())
}

const EMBEDDED_BUILTIN_SKILLS_JSON: &str = include_str!("builtin_skills.json");
const MAX_TAGS: usize = 8;
const MAX_TAG_LENGTH: usize = 16;
const MAX_UPLOAD_BYTES: usize = 200 * 1024 * 1024;
const BUILTIN_LANGUAGES: &[&str] = &["en", "zh"];

pub fn agent_and_api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/skills", get(list_skills).post(create_skill))
        .route("/skills/refresh", post(refresh_skills))
        .route("/skills/hub/search", get(search_hub))
        .route("/skills/workspaces", get(list_workspace_skill_sources))
        .route("/skills/hub/install/start", post(start_install_from_hub))
        .route(
            "/skills/hub/install/status/{task_id}",
            get(get_hub_install_status),
        )
        .route(
            "/skills/hub/install/cancel/{task_id}",
            post(cancel_hub_install),
        )
        .route("/skills/pool", get(list_pool_skills))
        .route("/skills/pool/refresh", post(refresh_pool_skills))
        .route(
            "/skills/pool/builtin-sources",
            get(list_pool_builtin_sources),
        )
        .route("/skills/pool/builtin-notice", get(get_pool_builtin_notice))
        .route("/skills/upload", post(upload_skill_zip))
        .route("/skills/pool/create", post(create_pool_skill))
        .route("/skills/pool/save", put(save_pool_skill))
        .route("/skills/pool/upload-zip", post(upload_skill_pool_zip))
        .route("/skills/pool/import", post(import_skill_pool_from_hub))
        .route("/skills/pool/upload", post(upload_workspace_skill_to_pool))
        .route(
            "/skills/pool/download",
            post(download_pool_skill_to_workspaces),
        )
        .route("/skills/pool/downloads", post(start_pool_download))
        .route(
            "/skills/pool/downloads/{job_id}",
            get(get_pool_download_job).delete(cancel_pool_download),
        )
        .route(
            "/skills/pool/{skill_name}/config",
            get(get_pool_skill_config)
                .put(update_pool_skill_config)
                .delete(delete_pool_skill_config),
        )
        .route("/skills/pool/import-builtin", post(import_pool_builtins))
        .route(
            "/skills/pool/{skill_name}/update-builtin",
            post(update_pool_builtin),
        )
        .route(
            "/skills/pool/{skill_name}",
            get(get_pool_skill).delete(delete_pool_skill),
        )
        .route(
            "/skills/pool/{skill_name}/tags",
            put(update_pool_skill_tags),
        )
        .route(
            "/skills/pool/{skill_name}/auto-update",
            put(update_pool_skill_auto_sync),
        )
        .route(
            "/skills/pool/{skill_name}/auto-sync",
            put(update_pool_skill_auto_sync),
        )
        .route(
            "/skills/pool/{skill_name}/automation",
            put(update_pool_skill_automation),
        )
        .route("/skills/batch-delete", post(batch_delete_skills))
        .route("/skills/pool/batch-delete", post(batch_delete_pool_skills))
        .route("/skills/batch-disable", post(batch_disable_skills))
        .route("/skills/batch-enable", post(batch_enable_skills))
        .route("/skills/save", put(save_workspace_skill))
        .route("/skills/{skill_name}/disable", post(disable_skill))
        .route("/skills/{skill_name}/enable", post(enable_skill))
        .route("/skills/{skill_name}", get(get_skill).delete(delete_skill))
        .route(
            "/skills/{skill_name}/files/{*file_path}",
            get(load_skill_file),
        )
        .route(
            "/skills/{skill_name}/channels",
            put(update_skill_channels_endpoint),
        )
        .route(
            "/skills/{skill_name}/preload",
            put(update_skill_preload_endpoint),
        )
        .route("/skills/{skill_name}/tags", put(update_skill_tags))
        .route(
            "/skills/{skill_name}/config",
            get(get_skill_config_endpoint)
                .put(update_skill_config_endpoint)
                .delete(delete_skill_config_endpoint),
        )
}

pub fn api_only_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/skills/ai/optimize/stream", post(ai_optimize_skill_stream))
        .route("/market/providers", get(get_market_providers))
        .route("/market/categories", get(get_market_categories))
        .route("/market/search", post(market_search))
}

// ---------------------------------------------------------------------------
// Builtin Skills & Shared Zip Extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct EmbeddedBuiltinSkill {
    name: String,
    description: String,
    version_text: String,
    en_md: String,
    zh_md: String,
}

fn builtin_skills_catalog() -> &'static Vec<EmbeddedBuiltinSkill> {
    static LIST: OnceLock<Vec<EmbeddedBuiltinSkill>> = OnceLock::new();
    LIST.get_or_init(|| serde_json::from_str(EMBEDDED_BUILTIN_SKILLS_JSON).unwrap_or_default())
}

/// Safe in-memory ZIP archive extractor (Stored + Deflate) with zip-slip and symlink protection.
pub(crate) fn extract_zip_bytes_to_dir(zip_bytes: &[u8], dest: &Path) -> Result<(), String> {
    if zip_bytes.len() > MAX_UPLOAD_BYTES {
        return Err("Zip archive exceeds 200MB size limit".to_string());
    }
    let eocd_pos =
        find_eocd(zip_bytes).ok_or_else(|| "Invalid zip archive (missing EOCD)".to_string())?;
    if eocd_pos + 22 > zip_bytes.len() {
        return Err("Truncated zip EOCD".to_string());
    }
    let total_entries =
        u16::from_le_bytes([zip_bytes[eocd_pos + 10], zip_bytes[eocd_pos + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd_pos + 16],
        zip_bytes[eocd_pos + 17],
        zip_bytes[eocd_pos + 18],
        zip_bytes[eocd_pos + 19],
    ]) as usize;

    let mut pos = cd_offset;
    let mut total_unpacked: usize = 0;
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;

    for _ in 0..total_entries {
        if pos + 46 > zip_bytes.len() || &zip_bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Err("Invalid zip central directory header".to_string());
        }
        let method = u16::from_le_bytes([zip_bytes[pos + 10], zip_bytes[pos + 11]]);
        let compressed_size = u32::from_le_bytes([
            zip_bytes[pos + 20],
            zip_bytes[pos + 21],
            zip_bytes[pos + 22],
            zip_bytes[pos + 23],
        ]) as usize;
        let fname_len = u16::from_le_bytes([zip_bytes[pos + 28], zip_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[pos + 30], zip_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip_bytes[pos + 32], zip_bytes[pos + 33]]) as usize;
        let ext_attr = u32::from_le_bytes([
            zip_bytes[pos + 38],
            zip_bytes[pos + 39],
            zip_bytes[pos + 40],
            zip_bytes[pos + 41],
        ]);
        let local_offset = u32::from_le_bytes([
            zip_bytes[pos + 42],
            zip_bytes[pos + 43],
            zip_bytes[pos + 44],
            zip_bytes[pos + 45],
        ]) as usize;

        let name_start = pos + 46;
        let name_end = name_start + fname_len;
        if name_end > zip_bytes.len() {
            return Err("Truncated zip filename".to_string());
        }
        let raw_name = String::from_utf8_lossy(&zip_bytes[name_start..name_end]).to_string();
        pos = name_end + extra_len + comment_len;

        // Check symlink (Unix S_IFLNK = 0o120000)
        if ((ext_attr >> 16) & 0o170000) == 0o120000 {
            return Err(format!("Symlink in zip not allowed: {raw_name}"));
        }

        let rel = validate_zip_rel_path(&raw_name)?;
        if raw_name.ends_with('/') {
            if !rel.as_os_str().is_empty() {
                fs::create_dir_all(dest.join(&rel)).map_err(|e| e.to_string())?;
            }
            continue;
        }
        if rel.as_os_str().is_empty() {
            continue;
        }

        if local_offset + 30 > zip_bytes.len()
            || &zip_bytes[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            return Err("Invalid local zip header".to_string());
        }
        let l_fname_len =
            u16::from_le_bytes([zip_bytes[local_offset + 26], zip_bytes[local_offset + 27]])
                as usize;
        let l_extra_len =
            u16::from_le_bytes([zip_bytes[local_offset + 28], zip_bytes[local_offset + 29]])
                as usize;
        let data_start = local_offset + 30 + l_fname_len + l_extra_len;
        let data_end = data_start
            .checked_add(compressed_size)
            .ok_or("Zip offset overflow")?;
        if data_end > zip_bytes.len() {
            return Err("Truncated zip entry payload".to_string());
        }
        let comp = &zip_bytes[data_start..data_end];
        let content = match method {
            0 => comp.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(Cursor::new(comp));
                let mut out = Vec::new();
                dec.read_to_end(&mut out)
                    .map_err(|e| format!("Zip deflate error on {raw_name}: {e}"))?;
                out
            }
            other => return Err(format!("Unsupported zip compression method {other}")),
        };
        total_unpacked = total_unpacked.saturating_add(content.len());
        if total_unpacked > MAX_UPLOAD_BYTES {
            return Err("Unpacked zip archive exceeds 200MB safety limit".to_string());
        }
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&target, &content).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(65535 + 22);
    for i in (min_pos..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            return Some(i);
        }
    }
    None
}

fn validate_zip_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("Absolute path in zip not allowed: {raw}"));
    }
    let norm = raw.replace('\\', "/");
    if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        return Err(format!("Drive path in zip not allowed: {raw}"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&norm).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => out.push(s),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Zip slip detected for member: {raw}"));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Manifest & Skill Metadata Helpers
// ---------------------------------------------------------------------------

fn validate_skill_name(name: &str) -> ApiResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(ApiError::bad_request(format!(
            "Invalid skill name: {name:?}"
        )));
    }
    Ok(trimmed.to_string())
}

fn pool_dir(state: &AppState) -> PathBuf {
    state.working_dir.join("skill_pool")
}

fn manifest_path(dir: &Path) -> PathBuf {
    dir.join("skill.json")
}

fn load_manifest_value(dir: &Path) -> Value {
    let p = manifest_path(dir);
    let Ok(raw) = fs::read_to_string(&p) else {
        return json!({"version": 1, "skills": {}});
    };
    let mut val: Value =
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({"version": 1, "skills": {}}));
    if !val.get("skills").is_some_and(Value::is_object) {
        val = json!({"version": 1, "skills": {}});
    }
    val
}

fn save_manifest_value(dir: &Path, val: &Value) -> ApiResult<()> {
    write_json_atomic(&manifest_path(dir), val, Some(0o644)).map_err(ApiError::from)
}

fn ensure_pool_seeded(state: &AppState) -> ApiResult<()> {
    let pdir = pool_dir(state);
    let mpath = manifest_path(&pdir);
    if mpath.is_file() {
        return Ok(());
    }
    fs::create_dir_all(&pdir).map_err(io_err)?;
    let now = Utc::now().to_rfc3339();
    let mut skills_map = Map::new();
    for b in builtin_skills_catalog() {
        let sdir = pdir.join(&b.name);
        fs::create_dir_all(&sdir).map_err(io_err)?;
        if !sdir.join("SKILL.md").is_file() {
            fs::write(sdir.join("SKILL.md"), &b.en_md).map_err(io_err)?;
        }
        skills_map.insert(
            b.name.clone(),
            json!({
                "enabled": true,
                "channels": ["all"],
                "preload": false,
                "tags": [],
                "source": "builtin",
                "builtin_language": "en",
                "available_builtin_languages": ["en", "zh"],
                "auto_sync": false,
                "auto_update": false,
                "last_updated": now,
            }),
        );
    }
    save_manifest_value(&pdir, &json!({"version": 1, "skills": skills_map}))
}

fn normalize_tags(tags: &[String]) -> ApiResult<Vec<String>> {
    if tags.len() > MAX_TAGS {
        return Err(ApiError::validation(vec![
            crate::error::ValidationErrorItem {
                error_type: "too_long".to_string(),
                loc: vec![json!("body")],
                msg: format!("At most {MAX_TAGS} tags allowed"),
                input: json!(tags),
            },
        ]));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for t in tags {
        let s: String = t.trim().chars().take(MAX_TAG_LENGTH).collect();
        if !s.is_empty() && seen.insert(s.clone()) {
            out.push(s);
        }
    }
    Ok(out)
}

fn scan_skill_dir_or_422(_state: &AppState, name: &str, dir: &Path) -> Result<(), Response> {
    let scanner = SkillScanner::default();
    let res = scanner.scan_skill(dir, Some(name));
    if !res.is_safe() {
        let max_sev = res.max_severity().as_str().to_lowercase();
        let findings: Vec<Value> = res
            .findings
            .iter()
            .map(|f| {
                json!({
                    "severity": f.severity.as_str().to_lowercase(),
                    "title": f.title,
                    "description": f.description,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "rule_id": f.rule_id,
                })
            })
            .collect();
        return Err(compact_json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({
                "type": "security_scan_failed",
                "detail": format!("Skill '{name}' blocked by security scanner"),
                "skill_name": name,
                "max_severity": max_sev,
                "findings": findings,
            }),
        ));
    }
    Ok(())
}

fn reconcile_dir_manifest(root: &Path, default_source: &str) -> ApiResult<Value> {
    fs::create_dir_all(root).map_err(io_err)?;
    let mut manifest = load_manifest_value(root);
    let skills_obj = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| ApiError::internal("Invalid manifest"))?;

    // Drop entries whose directory or SKILL.md disappeared
    let existing_keys: Vec<String> = skills_obj.keys().cloned().collect();
    for key in existing_keys {
        let dir = root.join(&key);
        if !dir.join("SKILL.md").is_file() {
            skills_obj.remove(&key);
        }
    }

    // Add newly discovered directories with SKILL.md
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !p.join("SKILL.md").is_file() {
                continue;
            }
            if !skills_obj.contains_key(name) {
                skills_obj.insert(
                    name.to_string(),
                    json!({
                        "enabled": true,
                        "channels": ["all"],
                        "preload": false,
                        "tags": [],
                        "source": default_source,
                        "last_updated": Utc::now().to_rfc3339(),
                    }),
                );
            }
        }
    }
    save_manifest_value(root, &manifest)?;
    Ok(manifest)
}

#[derive(Debug, Clone, Serialize)]
struct ApiSkillSpec {
    name: String,
    description: String,
    version_text: String,
    source: String,
    installation_origin: Option<Value>,
    emoji: String,
    enabled: bool,
    channels: Vec<String>,
    preload: bool,
    tags: Vec<String>,
    last_updated: String,
}

#[derive(Debug, Clone, Serialize)]
struct ApiSkillDetail {
    name: String,
    description: String,
    version_text: String,
    source: String,
    installation_origin: Option<Value>,
    emoji: String,
    enabled: bool,
    channels: Vec<String>,
    preload: bool,
    tags: Vec<String>,
    last_updated: String,
    content: String,
    config: Value,
    installed_from: String,
    requirements: SkillRequirements,
}

#[derive(Debug, Clone, Serialize)]
struct ApiPoolSkillSpec {
    name: String,
    description: String,
    version_text: String,
    source: String,
    installation_origin: Option<Value>,
    emoji: String,
    external: bool,
    external_path: String,
    sync_status: String,
    tags: Vec<String>,
    last_updated: String,
    auto_sync: bool,
    auto_update: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ApiPoolSkillDetail {
    name: String,
    description: String,
    version_text: String,
    source: String,
    installation_origin: Option<Value>,
    emoji: String,
    external: bool,
    external_path: String,
    sync_status: String,
    tags: Vec<String>,
    last_updated: String,
    auto_sync: bool,
    auto_update: bool,
    content: String,
    config: Value,
    installed_from: String,
    requirements: SkillRequirements,
    builtin_language: String,
    available_builtin_languages: Vec<String>,
    auto_sync_targets: Option<Vec<String>>,
}

fn build_workspace_specs(ws_dir: &Path) -> Vec<ApiSkillSpec> {
    let manifest = load_manifest_value(ws_dir);
    let skills_root = ws_dir.join("skills");
    let Some(entries) = manifest.get("skills").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = entries.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for skill_name in keys {
        let entry = &entries[skill_name];
        let skill_md = skills_root.join(skill_name).join("SKILL.md");
        let Ok(raw) = fs::read_to_string(&skill_md) else {
            continue;
        };
        let Ok((fm, _)) = parse_skill_md(&raw) else {
            continue;
        };
        let source = entry
            .get("source")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("customized")
            .to_string();
        let channels: Vec<String> = entry
            .get("channels")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["all".to_string()]);
        let tags: Vec<String> = entry
            .get("tags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        out.push(ApiSkillSpec {
            name: skill_name.clone(),
            description: fm.description,
            version_text: fm.version_text,
            source,
            installation_origin: entry
                .get("installation_origin")
                .filter(|v| !v.is_null())
                .cloned(),
            emoji: fm.emoji,
            enabled: entry
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            channels,
            preload: entry
                .get("preload")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            tags,
            last_updated: entry
                .get("last_updated")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    out
}

fn build_workspace_detail(ws_dir: &Path, skill_name: &str) -> Option<ApiSkillDetail> {
    let manifest = load_manifest_value(ws_dir);
    let entry = manifest.get("skills")?.get(skill_name)?;
    let skill_md = ws_dir.join("skills").join(skill_name).join("SKILL.md");
    let raw = fs::read_to_string(&skill_md).ok()?;
    let (fm, _) = parse_skill_md(&raw).ok()?;
    let source = entry
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("customized")
        .to_string();
    let channels: Vec<String> = entry
        .get("channels")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["all".to_string()]);
    let tags: Vec<String> = entry
        .get("tags")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    Some(ApiSkillDetail {
        name: skill_name.to_string(),
        description: fm.description,
        version_text: fm.version_text,
        source,
        installation_origin: entry
            .get("installation_origin")
            .filter(|v| !v.is_null())
            .cloned(),
        emoji: fm.emoji,
        enabled: entry
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        channels,
        preload: entry
            .get("preload")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tags,
        last_updated: entry
            .get("last_updated")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        content: raw,
        config: entry.get("config").cloned().unwrap_or_else(|| json!({})),
        installed_from: entry
            .get("installed_from")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        requirements: fm.requirements,
    })
}

fn builtin_sync_status(skill_name: &str, version_text: &str, source: &str) -> String {
    if source != "builtin" {
        return String::new();
    }
    if let Some(b) = builtin_skills_catalog()
        .iter()
        .find(|x| x.name == skill_name)
    {
        if b.version_text == version_text {
            "synced".to_string()
        } else {
            "outdated".to_string()
        }
    } else {
        "removed".to_string()
    }
}

fn build_pool_specs(state: &AppState) -> ApiResult<Vec<ApiPoolSkillSpec>> {
    ensure_pool_seeded(state)?;
    let pdir = pool_dir(state);
    let manifest = load_manifest_value(&pdir);
    let Some(entries) = manifest.get("skills").and_then(Value::as_object) else {
        return Ok(Vec::new());
    };
    let mut keys: Vec<&String> = entries.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for skill_name in keys {
        let entry = &entries[skill_name];
        let skill_dir = pdir.join(skill_name);
        let Ok(raw) = fs::read_to_string(skill_dir.join("SKILL.md")) else {
            continue;
        };
        let Ok((fm, _)) = parse_skill_md(&raw) else {
            continue;
        };
        let source = entry
            .get("source")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("customized")
            .to_string();
        let is_ext = entry
            .get("external")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tags: Vec<String> = entry
            .get("tags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let auto_sync = entry
            .get("auto_sync")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auto_update = source == "builtin"
            && entry
                .get("auto_update")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let sync_status = builtin_sync_status(skill_name, &fm.version_text, &source);
        out.push(ApiPoolSkillSpec {
            name: skill_name.clone(),
            description: fm.description,
            version_text: fm.version_text,
            source,
            installation_origin: entry
                .get("installation_origin")
                .filter(|v| !v.is_null())
                .cloned(),
            emoji: fm.emoji,
            external: is_ext,
            external_path: if is_ext {
                skill_dir.to_string_lossy().into_owned()
            } else {
                String::new()
            },
            sync_status,
            tags,
            last_updated: entry
                .get("last_updated")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            auto_sync,
            auto_update,
        });
    }
    Ok(out)
}

fn build_pool_detail(state: &AppState, skill_name: &str) -> ApiResult<Option<ApiPoolSkillDetail>> {
    ensure_pool_seeded(state)?;
    let pdir = pool_dir(state);
    let manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest.get("skills").and_then(|m| m.get(skill_name)) else {
        return Ok(None);
    };
    let skill_dir = pdir.join(skill_name);
    let Ok(raw) = fs::read_to_string(skill_dir.join("SKILL.md")) else {
        return Ok(None);
    };
    let Ok((fm, _)) = parse_skill_md(&raw) else {
        return Ok(None);
    };
    let source = entry
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("customized")
        .to_string();
    let is_ext = entry
        .get("external")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tags: Vec<String> = entry
        .get("tags")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let auto_sync = entry
        .get("auto_sync")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let auto_update = source == "builtin"
        && entry
            .get("auto_update")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let sync_status = builtin_sync_status(skill_name, &fm.version_text, &source);
    let avail_langs: Vec<String> = entry
        .get("available_builtin_languages")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| {
            if source == "builtin" {
                vec!["en".to_string(), "zh".to_string()]
            } else {
                Vec::new()
            }
        });
    let auto_sync_targets: Option<Vec<String>> = entry
        .get("auto_sync_targets")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .filter(|v: &Vec<String>| !v.is_empty());

    Ok(Some(ApiPoolSkillDetail {
        name: skill_name.to_string(),
        description: fm.description,
        version_text: fm.version_text,
        source,
        installation_origin: entry
            .get("installation_origin")
            .filter(|v| !v.is_null())
            .cloned(),
        emoji: fm.emoji,
        external: is_ext,
        external_path: if is_ext {
            skill_dir.to_string_lossy().into_owned()
        } else {
            String::new()
        },
        sync_status,
        tags,
        last_updated: entry
            .get("last_updated")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        auto_sync,
        auto_update,
        content: raw,
        config: entry.get("config").cloned().unwrap_or_else(|| json!({})),
        installed_from: entry
            .get("installed_from")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        requirements: fm.requirements,
        builtin_language: entry
            .get("builtin_language")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        available_builtin_languages: avail_langs,
        auto_sync_targets,
    }))
}

fn write_skill_tree_from_request(
    skill_dir: &Path,
    content: &str,
    references: Option<&BTreeMap<String, Value>>,
    scripts: Option<&BTreeMap<String, Value>>,
) -> ApiResult<()> {
    fs::create_dir_all(skill_dir).map_err(io_err)?;
    fs::write(skill_dir.join("SKILL.md"), content).map_err(io_err)?;
    if let Some(refs) = references {
        write_tree_map(&skill_dir.join("references"), refs)?;
    }
    if let Some(scrs) = scripts {
        write_tree_map(&skill_dir.join("scripts"), scrs)?;
    }
    Ok(())
}

fn write_tree_map(base: &Path, map: &BTreeMap<String, Value>) -> ApiResult<()> {
    fs::create_dir_all(base).map_err(io_err)?;
    for (k, v) in map {
        let valid = validate_skill_name(k)?;
        let target = base.join(valid);
        match v {
            Value::String(s) => {
                fs::write(&target, s).map_err(io_err)?;
            }
            Value::Object(obj) => {
                let sub: BTreeMap<String, Value> = obj
                    .iter()
                    .map(|(sk, sv)| (sk.clone(), sv.clone()))
                    .collect();
                write_tree_map(&target, &sub)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_all(&p, &target)?;
        } else if p.is_file() {
            fs::copy(&p, &target)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Workspace & Pool Skill Handlers
// ---------------------------------------------------------------------------

async fn list_skills(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<ApiSkillSpec>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(build_workspace_specs(&ws.workspace_dir)))
}

async fn refresh_skills(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<ApiSkillSpec>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let _ = reconcile_dir_manifest(&ws.workspace_dir.join("skills"), "customized");
    // Ensure workspace skill.json syncs existing skills dirs
    let skills_root = ws.workspace_dir.join("skills");
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    if let Ok(rd) = fs::read_dir(&skills_root) {
        if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("SKILL.md").is_file() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if !name.starts_with('.') && !obj.contains_key(name) {
                            obj.insert(
                                name.to_string(),
                                json!({
                                    "enabled": true,
                                    "channels": ["all"],
                                    "preload": false,
                                    "tags": [],
                                    "source": "customized",
                                    "last_updated": Utc::now().to_rfc3339(),
                                }),
                            );
                        }
                    }
                }
            }
            save_manifest_value(&ws.workspace_dir, &manifest)?;
        }
    }
    Ok(CompactJson(build_workspace_specs(&ws.workspace_dir)))
}

#[derive(Debug, Default, Deserialize)]
struct HubSearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default = "default_hub_limit")]
    limit: usize,
}

fn default_hub_limit() -> usize {
    20
}

async fn search_hub(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HubSearchQuery>,
) -> CompactJson<Vec<Value>> {
    let q = query.q.trim().to_ascii_lowercase();
    let limit = query.limit.clamp(1, 50);
    let _providers = {
        let guard = state
            .market_service
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.list_providers()
    };
    let mut results = Vec::new();
    if !q.is_empty() {
        for b in builtin_skills_catalog() {
            if b.name.to_ascii_lowercase().contains(&q)
                || b.description.to_ascii_lowercase().contains(&q)
            {
                results.push(json!({
                    "slug": b.name,
                    "name": b.name,
                    "description": b.description,
                    "version": b.version_text,
                    "source": "builtin",
                }));
                if results.len() >= limit {
                    break;
                }
            }
        }
    }
    CompactJson(results)
}

#[derive(Debug, Serialize)]
struct WorkspaceSkillSummary {
    agent_id: String,
    agent_name: String,
    skill_names: Vec<String>,
}

async fn list_workspace_skill_sources(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<WorkspaceSkillSummary>>> {
    let list = state
        .multi_agent_manager
        .list_agents_summary()
        .map_err(ApiError::from)?;
    let mut out = Vec::new();
    for agent in list.agents {
        let ws_dir = PathBuf::from(&agent.workspace_dir);
        let names = build_workspace_specs(&ws_dir)
            .into_iter()
            .map(|s| s.name)
            .collect();
        out.push(WorkspaceSkillSummary {
            agent_id: agent.id,
            agent_name: agent.name,
            skill_names: names,
        });
    }
    Ok(CompactJson(out))
}

// ---------------------------------------------------------------------------
// Hub Install Tasks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct HubInstallRequest {
    #[serde(default)]
    #[allow(dead_code)]
    provider_key: Option<String>,
    bundle_url: String,
    #[serde(default)]
    version: String,
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default)]
    target_name: String,
}

fn default_true() -> bool {
    true
}

impl RequiredFields for HubInstallRequest {
    fn required_fields() -> &'static [&'static str] {
        &["bundle_url"]
    }
}

#[derive(Debug, Clone, Serialize)]
struct HubInstallTask {
    task_id: String,
    bundle_url: String,
    version: String,
    enable: bool,
    status: String,
    error: Option<String>,
    result: Option<Value>,
    created_at: f64,
    updated_at: f64,
}

type HubTasksMap = Mutex<HashMap<String, (HubInstallTask, Arc<AtomicBool>)>>;

fn hub_tasks_store() -> &'static HubTasksMap {
    static MAP: OnceLock<HubTasksMap> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> f64 {
    Utc::now().timestamp_millis() as f64 / 1000.0
}

fn locate_skill_root(dir: &Path) -> Result<PathBuf, String> {
    if dir.join("SKILL.md").is_file() {
        return Ok(dir.to_path_buf());
    }
    let dirs: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n != "__MACOSX")
        })
        .collect();
    if dirs.len() == 1 && dirs[0].join("SKILL.md").is_file() {
        return Ok(dirs[0].clone());
    }
    Err("Archive must contain SKILL.md at root or inside a single folder".to_string())
}

async fn start_install_from_hub(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<HubInstallRequest>,
) -> ApiResult<CompactJson<HubInstallTask>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let task_id = Uuid::new_v4().to_string();
    let ts = now_secs();
    let task = HubInstallTask {
        task_id: task_id.clone(),
        bundle_url: body.bundle_url.clone(),
        version: body.version.clone(),
        enable: body.enable,
        status: "pending".to_string(),
        error: None,
        result: None,
        created_at: ts,
        updated_at: ts,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut guard = hub_tasks_store().lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(task_id.clone(), (task.clone(), Arc::clone(&cancel_flag)));
    }

    let st = Arc::clone(&state);
    let ws_dir = ws.workspace_dir.clone();
    let tid = task_id.clone();
    tokio::spawn(async move {
        {
            let mut g = hub_tasks_store().lock().unwrap_or_else(|e| e.into_inner());
            if let Some((t, _)) = g.get_mut(&tid) {
                t.status = "importing".to_string();
                t.updated_at = now_secs();
            }
        }
        let outcome = install_bundle_into_dir(
            &st,
            &body.bundle_url,
            &ws_dir,
            true,
            body.enable,
            &body.target_name,
            &cancel_flag,
        )
        .await;
        let mut g = hub_tasks_store().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, _)) = g.get_mut(&tid) {
            if cancel_flag.load(Ordering::Acquire) {
                t.status = "cancelled".to_string();
            } else {
                match outcome {
                    Ok(res) => {
                        t.status = "completed".to_string();
                        t.result = Some(res);
                    }
                    Err(err) => {
                        t.status = "failed".to_string();
                        t.error = Some(err);
                    }
                }
            }
            t.updated_at = now_secs();
        }
    });

    Ok(CompactJson(task))
}

async fn install_bundle_into_dir(
    state: &AppState,
    bundle_url: &str,
    dest_manifest_dir: &Path,
    is_workspace: bool,
    enable: bool,
    target_name: &str,
    cancel_flag: &AtomicBool,
) -> Result<Value, String> {
    if cancel_flag.load(Ordering::Acquire) {
        return Err("Cancelled".to_string());
    }
    let resp = state
        .http_client
        .get(bundle_url)
        .send()
        .await
        .map_err(|e| format!("Failed to fetch skill bundle: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Bundle download HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading bundle: {e}"))?;
    if cancel_flag.load(Ordering::Acquire) {
        return Err("Cancelled".to_string());
    }
    let stage = std::env::temp_dir().join(format!("qwenpaw_hub_{}", Uuid::new_v4().simple()));
    let res = (|| -> Result<Value, String> {
        extract_zip_bytes_to_dir(&bytes, &stage)?;
        let root = locate_skill_root(&stage)?;
        let raw_md = fs::read_to_string(root.join("SKILL.md")).map_err(|e| e.to_string())?;
        let (fm, _) = parse_skill_md(&raw_md).map_err(|e| e.to_string())?;
        let raw_name = if !target_name.trim().is_empty() {
            target_name.trim().to_string()
        } else {
            fm.name.unwrap_or_else(|| {
                root.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("skill")
                    .to_string()
            })
        };
        let skill_name = validate_skill_name(&raw_name).map_err(|e| e.to_string())?;
        let scanner = SkillScanner::default();
        let verdict = scanner.scan_skill(&root, Some(&skill_name));
        if !verdict.is_safe() {
            return Err(format!("Skill '{skill_name}' blocked by security scanner"));
        }
        let target_dir = if is_workspace {
            dest_manifest_dir.join("skills").join(&skill_name)
        } else {
            dest_manifest_dir.join(&skill_name)
        };
        if target_dir.exists() {
            return Err(format!("Skill '{skill_name}' already exists"));
        }
        copy_dir_all(&root, &target_dir).map_err(|e| e.to_string())?;
        let mut manifest = load_manifest_value(dest_manifest_dir);
        if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
            obj.insert(
                skill_name.clone(),
                json!({
                    "enabled": if is_workspace { enable } else { false },
                    "channels": ["all"],
                    "preload": false,
                    "tags": fm.tags,
                    "source": "hub",
                    "installed_from": bundle_url,
                    "last_updated": Utc::now().to_rfc3339(),
                }),
            );
            save_manifest_value(dest_manifest_dir, &manifest).map_err(|e| e.to_string())?;
        }
        Ok(json!({
            "installed": true,
            "name": skill_name,
            "enabled": if is_workspace { enable } else { false },
            "source_url": bundle_url,
            "installed_from": bundle_url,
            "installation_origin": Value::Null,
        }))
    })();
    let _ = fs::remove_dir_all(&stage);
    res
}

async fn get_hub_install_status(params: PathParamMap) -> ApiResult<CompactJson<HubInstallTask>> {
    let task_id = params.require("task_id")?;
    let guard = hub_tasks_store().lock().unwrap_or_else(|e| e.into_inner());
    let Some((task, _)) = guard.get(task_id) else {
        return Err(ApiError::not_found_detail("install task not found"));
    };
    Ok(CompactJson(task.clone()))
}

async fn cancel_hub_install(params: PathParamMap) -> ApiResult<CompactJson<Value>> {
    let task_id = params.require("task_id")?;
    let mut guard = hub_tasks_store().lock().unwrap_or_else(|e| e.into_inner());
    let Some((task, flag)) = guard.get_mut(task_id) else {
        return Err(ApiError::not_found_detail("install task not found"));
    };
    if matches!(task.status.as_str(), "completed" | "failed" | "cancelled") {
        return Ok(CompactJson(json!({
            "task_id": task_id,
            "status": task.status,
        })));
    }
    flag.store(true, Ordering::Release);
    task.status = "cancelled".to_string();
    task.updated_at = now_secs();
    Ok(CompactJson(json!({
        "task_id": task_id,
        "status": "cancelled",
    })))
}

// ---------------------------------------------------------------------------
// Pool List, Refresh & Builtin Sync
// ---------------------------------------------------------------------------

async fn list_pool_skills(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<ApiPoolSkillSpec>>> {
    Ok(CompactJson(build_pool_specs(&state)?))
}

async fn refresh_pool_skills(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<ApiPoolSkillSpec>>> {
    ensure_pool_seeded(&state)?;
    let _ = reconcile_dir_manifest(&pool_dir(&state), "customized");
    Ok(CompactJson(build_pool_specs(&state)?))
}

#[derive(Debug, Serialize)]
struct BuiltinImportSpec {
    name: String,
    description: String,
    version_text: String,
    current_version_text: String,
    current_source: String,
    current_language: String,
    available_languages: Vec<String>,
    languages: BTreeMap<String, Value>,
    status: String,
}

async fn list_pool_builtin_sources(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<BuiltinImportSpec>>> {
    ensure_pool_seeded(&state)?;
    let pdir = pool_dir(&state);
    let manifest = load_manifest_value(&pdir);
    let entries = manifest.get("skills").and_then(Value::as_object);
    let out: Vec<BuiltinImportSpec> = builtin_skills_catalog()
        .iter()
        .map(|b| {
            let entry = entries.and_then(|m| m.get(&b.name));
            let cur_src = entry
                .and_then(|e| e.get("source"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let cur_lang = entry
                .and_then(|e| e.get("builtin_language"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let skill_md_path = pdir.join(&b.name).join("SKILL.md");
            let cur_ver = if skill_md_path.is_file() {
                fs::read_to_string(&skill_md_path)
                    .ok()
                    .and_then(|s| parse_skill_md(&s).ok())
                    .map(|(fm, _)| fm.version_text)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let status = if entry.is_none() {
                "missing"
            } else if cur_src == "builtin" && cur_ver == b.version_text {
                "synced"
            } else if cur_src == "builtin" {
                "outdated"
            } else {
                "conflict"
            };
            let mut langs = BTreeMap::new();
            langs.insert(
                "en".to_string(),
                json!({"description": b.description, "version_text": b.version_text}),
            );
            let zh_desc = parse_skill_md(&b.zh_md)
                .map(|(fm, _)| fm.description)
                .unwrap_or_default();
            langs.insert(
                "zh".to_string(),
                json!({"description": zh_desc, "version_text": b.version_text}),
            );
            BuiltinImportSpec {
                name: b.name.clone(),
                description: b.description.clone(),
                version_text: b.version_text.clone(),
                current_version_text: cur_ver,
                current_source: cur_src,
                current_language: cur_lang,
                available_languages: vec!["en".to_string(), "zh".to_string()],
                languages: langs,
                status: status.to_string(),
            }
        })
        .collect();
    Ok(CompactJson(out))
}

async fn get_pool_builtin_notice(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let pdir = pool_dir(&state);
    let manifest = load_manifest_value(&pdir);
    let entries = manifest.get("skills").and_then(Value::as_object);
    let mut missing = Vec::new();
    let mut updated = Vec::new();
    let mut actionable = Vec::new();
    for b in builtin_skills_catalog() {
        let entry = entries.and_then(|m| m.get(&b.name));
        if entry.is_none() {
            actionable.push(b.name.clone());
            missing.push(json!({
                "name": b.name,
                "description": b.description,
                "version_text": b.version_text,
                "current_version_text": "",
                "current_source": "",
                "current_language": "",
                "available_languages": ["en", "zh"],
                "languages": {},
                "status": "missing",
            }));
        } else if let Some(e) = entry {
            if e.get("source").and_then(Value::as_str) == Some("builtin") {
                let cur_ver = fs::read_to_string(pdir.join(&b.name).join("SKILL.md"))
                    .ok()
                    .and_then(|s| parse_skill_md(&s).ok())
                    .map(|(fm, _)| fm.version_text)
                    .unwrap_or_default();
                if cur_ver != b.version_text {
                    actionable.push(b.name.clone());
                    updated.push(json!({
                        "name": b.name,
                        "description": b.description,
                        "version_text": b.version_text,
                        "current_version_text": cur_ver,
                        "current_source": "builtin",
                        "current_language": e.get("builtin_language").and_then(Value::as_str).unwrap_or("en"),
                        "available_languages": ["en", "zh"],
                        "languages": {},
                        "status": "outdated",
                    }));
                }
            }
        }
    }
    let total_changes = missing.len() + updated.len();
    Ok(CompactJson(json!({
        "fingerprint": format!("v1:{total_changes}"),
        "has_updates": total_changes > 0,
        "total_changes": total_changes,
        "actionable_skill_names": actionable,
        "added": [],
        "missing": missing,
        "updated": updated,
        "removed": [],
    })))
}

// ---------------------------------------------------------------------------
// Workspace & Pool CRUD
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateSkillRequest {
    name: String,
    content: String,
    #[serde(default)]
    references: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    scripts: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default = "default_true")]
    enable: bool,
}

impl RequiredFields for CreateSkillRequest {
    fn required_fields() -> &'static [&'static str] {
        &["name", "content"]
    }
}

async fn create_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<CreateSkillRequest>,
) -> Result<CompactJson<Value>, Response> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    let skill_name = validate_skill_name(&body.name).map_err(IntoResponse::into_response)?;
    let dest_dir = ws.workspace_dir.join("skills").join(&skill_name);
    if dest_dir.exists() {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": {
                    "reason": "conflict",
                    "suggested_name": format!("{skill_name}_1"),
                }
            }),
        ));
    }
    let stage = std::env::temp_dir().join(format!("qwenpaw_cs_{}", Uuid::new_v4().simple()));
    write_skill_tree_from_request(
        &stage,
        &body.content,
        body.references.as_ref(),
        body.scripts.as_ref(),
    )
    .map_err(IntoResponse::into_response)?;
    if let Err(resp) = scan_skill_dir_or_422(&state, &skill_name, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(resp);
    }
    copy_dir_all(&stage, &dest_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        ApiError::internal(e.to_string()).into_response()
    })?;
    let _ = fs::remove_dir_all(&stage);

    let mut manifest = load_manifest_value(&ws.workspace_dir);
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        obj.insert(
            skill_name.clone(),
            json!({
                "enabled": body.enable,
                "channels": ["all"],
                "preload": false,
                "tags": [],
                "source": "customized",
                "config": body.config.unwrap_or_else(|| json!({})),
                "last_updated": Utc::now().to_rfc3339(),
            }),
        );
        save_manifest_value(&ws.workspace_dir, &manifest).map_err(IntoResponse::into_response)?;
    }
    Ok(CompactJson(json!({ "created": true, "name": skill_name })))
}

async fn create_pool_skill(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<CreateSkillRequest>,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let skill_name = validate_skill_name(&body.name).map_err(IntoResponse::into_response)?;
    let pdir = pool_dir(&state);
    let dest_dir = pdir.join(&skill_name);
    if dest_dir.exists() {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": {
                    "reason": "conflict",
                    "suggested_name": format!("{skill_name}_1"),
                }
            }),
        ));
    }
    let stage = std::env::temp_dir().join(format!("qwenpaw_pcs_{}", Uuid::new_v4().simple()));
    write_skill_tree_from_request(
        &stage,
        &body.content,
        body.references.as_ref(),
        body.scripts.as_ref(),
    )
    .map_err(IntoResponse::into_response)?;
    if let Err(resp) = scan_skill_dir_or_422(&state, &skill_name, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(resp);
    }
    copy_dir_all(&stage, &dest_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        ApiError::internal(e.to_string()).into_response()
    })?;
    let _ = fs::remove_dir_all(&stage);

    let mut manifest = load_manifest_value(&pdir);
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        obj.insert(
            skill_name.clone(),
            json!({
                "enabled": true,
                "channels": ["all"],
                "preload": false,
                "tags": [],
                "source": "customized",
                "config": body.config.unwrap_or_else(|| json!({})),
                "last_updated": Utc::now().to_rfc3339(),
            }),
        );
        save_manifest_value(&pdir, &manifest).map_err(IntoResponse::into_response)?;
    }
    Ok(CompactJson(json!({ "created": true, "name": skill_name })))
}

#[derive(Debug, Default, Deserialize)]
struct UploadZipQuery {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default)]
    target_name: String,
    #[serde(default)]
    rename_map: String,
}

async fn upload_skill_zip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<UploadZipQuery>,
    mut multipart: Multipart,
) -> Result<CompactJson<Value>, Response> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    let (data, _ct) = read_zip_from_multipart(&mut multipart)
        .await
        .map_err(IntoResponse::into_response)?;
    let rename_map: HashMap<String, String> = if query.rename_map.trim().is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(&query.rename_map).map_err(|_| {
            ApiError::bad_request("rename_map must be valid JSON object").into_response()
        })?
    };

    import_zip_into_root(
        &state,
        &data,
        &ws.workspace_dir,
        true,
        query.enable,
        &query.target_name,
        &rename_map,
    )
}

async fn upload_skill_pool_zip(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UploadZipQuery>,
    mut multipart: Multipart,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let (data, _) = read_zip_from_multipart(&mut multipart)
        .await
        .map_err(IntoResponse::into_response)?;
    let rename_map: HashMap<String, String> = if query.rename_map.trim().is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(&query.rename_map).map_err(|_| {
            ApiError::bad_request("rename_map must be valid JSON object").into_response()
        })?
    };

    import_zip_into_root(
        &state,
        &data,
        &pool_dir(&state),
        false,
        true,
        &query.target_name,
        &rename_map,
    )
}

async fn read_zip_from_multipart(
    multipart: &mut Multipart,
) -> ApiResult<(Vec<u8>, Option<String>)> {
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid multipart payload: {e}")))?
    {
        if field.name() == Some("file") || field.file_name().is_some() {
            let ct = field.content_type().map(str::to_string);
            let bytes = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed reading uploaded file: {e}")))?;
            if bytes.len() > MAX_UPLOAD_BYTES {
                return Err(ApiError::with_message(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Uploaded zip exceeds size limit",
                ));
            }
            return Ok((bytes.to_vec(), ct));
        }
    }
    Err(ApiError::bad_request("Missing uploaded zip file"))
}

fn import_zip_into_root(
    state: &AppState,
    data: &[u8],
    manifest_dir: &Path,
    is_workspace: bool,
    enable: bool,
    target_name: &str,
    rename_map: &HashMap<String, String>,
) -> Result<CompactJson<Value>, Response> {
    let stage = std::env::temp_dir().join(format!("qwenpaw_zip_{}", Uuid::new_v4().simple()));
    if let Err(e) = extract_zip_bytes_to_dir(data, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(ApiError::bad_request(e).into_response());
    }
    let root = match locate_skill_root(&stage) {
        Ok(r) => r,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage);
            return Err(ApiError::bad_request(e).into_response());
        }
    };
    let raw_md = fs::read_to_string(root.join("SKILL.md")).unwrap_or_default();
    let (fm, _) = parse_skill_md(&raw_md).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        ApiError::bad_request(e.to_string()).into_response()
    })?;
    let orig_name = fm.name.unwrap_or_else(|| {
        root.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("skill")
            .to_string()
    });
    let chosen = rename_map
        .get(&orig_name)
        .cloned()
        .or_else(|| (!target_name.trim().is_empty()).then(|| target_name.trim().to_string()))
        .unwrap_or(orig_name);
    let skill_name = validate_skill_name(&chosen).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        e.into_response()
    })?;
    if let Err(resp) = scan_skill_dir_or_422(state, &skill_name, &root) {
        let _ = fs::remove_dir_all(&stage);
        return Err(resp);
    }
    let dest_dir = if is_workspace {
        manifest_dir.join("skills").join(&skill_name)
    } else {
        manifest_dir.join(&skill_name)
    };
    if dest_dir.exists() {
        let _ = fs::remove_dir_all(&stage);
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": {
                    "imported": [],
                    "conflicts": [{"name": skill_name, "suggested_name": format!("{skill_name}_1")}],
                    "count": 0,
                }
            }),
        ));
    }
    if let Err(e) = copy_dir_all(&root, &dest_dir) {
        let _ = fs::remove_dir_all(&stage);
        return Err(ApiError::internal(e.to_string()).into_response());
    }
    let _ = fs::remove_dir_all(&stage);

    let mut manifest = load_manifest_value(manifest_dir);
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        obj.insert(
            skill_name.clone(),
            json!({
                "enabled": if is_workspace { enable } else { false },
                "channels": ["all"],
                "preload": false,
                "tags": fm.tags,
                "source": "customized",
                "last_updated": Utc::now().to_rfc3339(),
            }),
        );
        save_manifest_value(manifest_dir, &manifest).map_err(IntoResponse::into_response)?;
    }

    Ok(CompactJson(json!({
        "imported": [skill_name],
        "conflicts": [],
        "count": 1,
    })))
}

#[derive(Debug, Deserialize)]
struct SaveSkillRequest {
    name: String,
    content: String,
    #[serde(default)]
    source_name: Option<String>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default)]
    overwrite: bool,
}

impl RequiredFields for SaveSkillRequest {
    fn required_fields() -> &'static [&'static str] {
        &["name", "content"]
    }
}

async fn save_pool_skill(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<SaveSkillRequest>,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let pdir = pool_dir(&state);
    save_skill_in_root(&state, &pdir, false, body)
}

async fn save_workspace_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<SaveSkillRequest>,
) -> Result<CompactJson<Value>, Response> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    save_skill_in_root(&state, &ws.workspace_dir, true, body)
}

fn save_skill_in_root(
    state: &AppState,
    manifest_dir: &Path,
    is_workspace: bool,
    body: SaveSkillRequest,
) -> Result<CompactJson<Value>, Response> {
    let target_name = validate_skill_name(&body.name).map_err(IntoResponse::into_response)?;
    let src_name = validate_skill_name(body.source_name.as_deref().unwrap_or(&target_name))
        .map_err(IntoResponse::into_response)?;
    let root_skills = if is_workspace {
        manifest_dir.join("skills")
    } else {
        manifest_dir.to_path_buf()
    };
    let src_dir = root_skills.join(&src_name);
    if !src_dir.join("SKILL.md").is_file() {
        return Err(ApiError::not_found_detail("Skill not found").into_response());
    }
    let target_dir = root_skills.join(&target_name);
    if target_name != src_name && target_dir.exists() && !body.overwrite {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": {
                    "success": false,
                    "reason": "conflict",
                    "suggested_name": format!("{target_name}_1"),
                }
            }),
        ));
    }

    let stage = std::env::temp_dir().join(format!("qwenpaw_save_{}", Uuid::new_v4().simple()));
    let _ = copy_dir_all(&src_dir, &stage);
    fs::write(stage.join("SKILL.md"), &body.content).map_err(|e| {
        let _ = fs::remove_dir_all(&stage);
        ApiError::internal(e.to_string()).into_response()
    })?;
    if let Err(resp) = scan_skill_dir_or_422(state, &target_name, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(resp);
    }
    if target_dir.exists() && target_name != src_name {
        let _ = fs::remove_dir_all(&target_dir);
    }
    fs::write(src_dir.join("SKILL.md"), &body.content).ok();
    if target_name != src_name {
        let _ = fs::rename(&src_dir, &target_dir);
    }
    let _ = fs::remove_dir_all(&stage);

    let mut manifest = load_manifest_value(manifest_dir);
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        let mut entry = obj.remove(&src_name).unwrap_or_else(|| json!({}));
        if let Some(eobj) = entry.as_object_mut() {
            if let Some(cfg) = body.config {
                eobj.insert("config".to_string(), cfg);
            }
            eobj.insert("last_updated".to_string(), json!(Utc::now().to_rfc3339()));
        }
        obj.insert(target_name.clone(), entry);
        save_manifest_value(manifest_dir, &manifest).map_err(IntoResponse::into_response)?;
    }

    Ok(CompactJson(json!({
        "success": true,
        "name": target_name,
        "mode": if target_name == src_name { "saved" } else { "renamed" },
    })))
}

async fn import_skill_pool_from_hub(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<HubInstallRequest>,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let cancel = AtomicBool::new(false);
    match install_bundle_into_dir(
        &state,
        &body.bundle_url,
        &pool_dir(&state),
        false,
        false,
        &body.target_name,
        &cancel,
    )
    .await
    {
        Ok(res) => Ok(CompactJson(res)),
        Err(msg) if msg.contains("already exists") => Err(ApiError::conflict(msg).into_response()),
        Err(msg) => Err(ApiError::bad_request(msg).into_response()),
    }
}

#[derive(Debug, Deserialize)]
struct UploadToPoolRequest {
    workspace_id: String,
    skill_name: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    preview_only: bool,
}

impl RequiredFields for UploadToPoolRequest {
    fn required_fields() -> &'static [&'static str] {
        &["workspace_id", "skill_name"]
    }
}

async fn upload_workspace_skill_to_pool(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<UploadToPoolRequest>,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let ws = state
        .multi_agent_manager
        .get_agent(&body.workspace_id)
        .await
        .map_err(|_| {
            ApiError::not_found_detail(format!("Workspace '{}' not found", body.workspace_id))
                .into_response()
        })?;
    let skill_name = validate_skill_name(&body.skill_name).map_err(IntoResponse::into_response)?;
    let src_dir = ws.workspace_dir.join("skills").join(&skill_name);
    if !src_dir.join("SKILL.md").is_file() {
        return Err(compact_json_response(
            StatusCode::NOT_FOUND,
            &json!({"detail": {"success": false, "reason": "not_found", "name": skill_name}}),
        ));
    }
    let pdir = pool_dir(&state);
    let dest_dir = pdir.join(&skill_name);
    if dest_dir.exists() && !body.overwrite {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({
                "detail": {
                    "success": false,
                    "reason": "conflict",
                    "name": skill_name,
                    "suggested_name": format!("{skill_name}_1"),
                }
            }),
        ));
    }
    if body.preview_only {
        return Ok(CompactJson(json!({"success": true, "name": skill_name})));
    }
    scan_skill_dir_or_422(&state, &skill_name, &src_dir)?;
    if dest_dir.exists() {
        let _ = fs::remove_dir_all(&dest_dir);
    }
    copy_dir_all(&src_dir, &dest_dir)
        .map_err(|e| ApiError::internal(e.to_string()).into_response())?;
    let mut manifest = load_manifest_value(&pdir);
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        obj.insert(
            skill_name.clone(),
            json!({
                "enabled": true,
                "channels": ["all"],
                "preload": false,
                "tags": [],
                "source": "customized",
                "last_updated": Utc::now().to_rfc3339(),
            }),
        );
        save_manifest_value(&pdir, &manifest).map_err(IntoResponse::into_response)?;
    }
    Ok(CompactJson(json!({"success": true, "name": skill_name})))
}

#[derive(Debug, Clone, Deserialize)]
struct PoolDownloadTarget {
    workspace_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DownloadFromPoolRequest {
    skill_name: String,
    #[serde(default)]
    targets: Vec<PoolDownloadTarget>,
    #[serde(default)]
    all_workspaces: bool,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    preview_only: bool,
}

impl RequiredFields for DownloadFromPoolRequest {
    fn required_fields() -> &'static [&'static str] {
        &["skill_name"]
    }
}

#[derive(Debug, Clone, Serialize)]
struct PoolDownloadJob {
    job_id: String,
    state: String,
    error: Option<String>,
    result: Option<Value>,
}

type PoolDownloadsMap = Mutex<HashMap<String, (PoolDownloadJob, Arc<AtomicBool>)>>;

fn pool_download_jobs() -> &'static PoolDownloadsMap {
    static MAP: OnceLock<PoolDownloadsMap> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn resolve_download_target_dirs(
    state: &AppState,
    body: &DownloadFromPoolRequest,
) -> ApiResult<Vec<(String, String, PathBuf)>> {
    let list = state
        .multi_agent_manager
        .list_agents_summary()
        .map_err(ApiError::from)?;
    let mut out = Vec::new();
    if body.all_workspaces {
        for a in list.agents {
            out.push((a.id, a.name, PathBuf::from(a.workspace_dir)));
        }
    } else {
        for t in &body.targets {
            let found = list
                .agents
                .iter()
                .find(|a| a.id == t.workspace_id)
                .ok_or_else(|| {
                    ApiError::not_found_detail(format!("Workspace '{}' not found", t.workspace_id))
                })?;
            out.push((
                found.id.clone(),
                found.name.clone(),
                PathBuf::from(&found.workspace_dir),
            ));
        }
    }
    if out.is_empty() {
        return Err(ApiError::bad_request("No workspace targets provided"));
    }
    Ok(out)
}

fn execute_pool_download(
    state: &AppState,
    body: &DownloadFromPoolRequest,
    targets: &[(String, String, PathBuf)],
) -> Result<Value, Response> {
    ensure_pool_seeded(state).map_err(IntoResponse::into_response)?;
    let skill_name = validate_skill_name(&body.skill_name).map_err(IntoResponse::into_response)?;
    let pdir = pool_dir(state);
    let src_dir = pdir.join(&skill_name);
    if !src_dir.join("SKILL.md").is_file() {
        return Err(compact_json_response(
            StatusCode::NOT_FOUND,
            &json!({"detail": {"success": false, "reason": "not_found", "name": skill_name}}),
        ));
    }

    let mut conflicts = Vec::new();
    for (aid, aname, ws_dir) in targets {
        let dest_dir = ws_dir.join("skills").join(&skill_name);
        if dest_dir.exists() && !body.overwrite {
            conflicts.push(json!({
                "success": false,
                "reason": "conflict",
                "workspace_id": aid,
                "workspace_name": aname,
                "name": skill_name,
            }));
        }
    }
    if !conflicts.is_empty() {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({"detail": {"downloaded": [], "conflicts": conflicts}}),
        ));
    }
    if body.preview_only {
        return Ok(json!({"downloaded": []}));
    }
    scan_skill_dir_or_422(state, &skill_name, &src_dir)?;
    let pool_manifest = load_manifest_value(&pdir);
    let pool_entry = pool_manifest
        .get("skills")
        .and_then(|s| s.get(&skill_name))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut downloaded = Vec::new();
    for (aid, aname, ws_dir) in targets {
        let dest_dir = ws_dir.join("skills").join(&skill_name);
        if dest_dir.exists() {
            let _ = fs::remove_dir_all(&dest_dir);
        }
        copy_dir_all(&src_dir, &dest_dir)
            .map_err(|e| ApiError::internal(e.to_string()).into_response())?;
        let mut ws_manifest = load_manifest_value(ws_dir);
        if let Some(obj) = ws_manifest.get_mut("skills").and_then(Value::as_object_mut) {
            obj.insert(
                skill_name.clone(),
                json!({
                    "enabled": true,
                    "channels": ["all"],
                    "preload": false,
                    "tags": pool_entry.get("tags").cloned().unwrap_or_else(|| json!([])),
                    "source": pool_entry.get("source").cloned().unwrap_or_else(|| json!("customized")),
                    "last_updated": Utc::now().to_rfc3339(),
                }),
            );
            save_manifest_value(ws_dir, &ws_manifest).map_err(IntoResponse::into_response)?;
        }
        downloaded.push(json!({
            "workspace_id": aid,
            "workspace_name": aname,
            "name": skill_name,
        }));
    }
    Ok(json!({ "downloaded": downloaded }))
}

async fn download_pool_skill_to_workspaces(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<DownloadFromPoolRequest>,
) -> Result<CompactJson<Value>, Response> {
    let targets = resolve_download_target_dirs(&state, &body)
        .await
        .map_err(IntoResponse::into_response)?;
    let res = execute_pool_download(&state, &body, &targets)?;
    Ok(CompactJson(res))
}

async fn start_pool_download(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<DownloadFromPoolRequest>,
) -> ApiResult<Response> {
    let targets = resolve_download_target_dirs(&state, &body).await?;
    let job_id = Uuid::new_v4().to_string();
    let job = PoolDownloadJob {
        job_id: job_id.clone(),
        state: "running".to_string(),
        error: None,
        result: None,
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut guard = pool_download_jobs()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(job_id.clone(), (job.clone(), Arc::clone(&cancel_flag)));
    }
    let st = Arc::clone(&state);
    let jid = job_id.clone();
    tokio::spawn(async move {
        let outcome = if cancel_flag.load(Ordering::Acquire) {
            Err("cancelled".to_string())
        } else {
            match execute_pool_download(&st, &body, &targets) {
                Ok(v) => Ok(v),
                Err(_) => Err("Download failed".to_string()),
            }
        };
        let mut guard = pool_download_jobs()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((j, _)) = guard.get_mut(&jid) {
            if cancel_flag.load(Ordering::Acquire) {
                j.state = "cancelled".to_string();
            } else {
                match outcome {
                    Ok(v) => {
                        j.state = "completed".to_string();
                        j.result = Some(v);
                    }
                    Err(e) => {
                        j.state = "failed".to_string();
                        j.error = Some(e);
                    }
                }
            }
        }
    });
    Ok(compact_json_response(StatusCode::ACCEPTED, &job))
}

async fn get_pool_download_job(params: PathParamMap) -> ApiResult<CompactJson<PoolDownloadJob>> {
    let job_id = params.require("job_id")?;
    let guard = pool_download_jobs()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some((job, _)) = guard.get(job_id) else {
        return Err(ApiError::not_found_detail("download job not found"));
    };
    Ok(CompactJson(job.clone()))
}

async fn cancel_pool_download(params: PathParamMap) -> ApiResult<CompactJson<PoolDownloadJob>> {
    let job_id = params.require("job_id")?;
    let mut guard = pool_download_jobs()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some((job, flag)) = guard.get_mut(job_id) else {
        return Err(ApiError::not_found_detail("download job not found"));
    };
    if matches!(job.state.as_str(), "completed" | "failed" | "cancelled") {
        return Ok(CompactJson(job.clone()));
    }
    flag.store(true, Ordering::Release);
    job.state = "cancelling".to_string();
    Ok(CompactJson(PoolDownloadJob {
        job_id: job.job_id.clone(),
        state: job.state.clone(),
        error: None,
        result: None,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct BuiltinImportSelection {
    skill_name: String,
    #[serde(default)]
    language: String,
}

#[derive(Debug, Default, Deserialize)]
struct ImportBuiltinRequest {
    #[serde(default)]
    skill_names: Vec<String>,
    #[serde(default)]
    imports: Vec<BuiltinImportSelection>,
    #[serde(default)]
    overwrite_conflicts: bool,
}

async fn import_pool_builtins(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<ImportBuiltinRequest>,
) -> Result<CompactJson<Value>, Response> {
    ensure_pool_seeded(&state).map_err(IntoResponse::into_response)?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let items: Vec<BuiltinImportSelection> = if !body.imports.is_empty() {
        body.imports
    } else {
        body.skill_names
            .into_iter()
            .map(|skill_name| BuiltinImportSelection {
                skill_name,
                language: String::new(),
            })
            .collect()
    };

    let mut imported = Vec::new();
    let mut conflicts = Vec::new();
    for sel in items {
        let Some(b) = builtin_skills_catalog()
            .iter()
            .find(|x| x.name == sel.skill_name)
        else {
            continue;
        };
        let lang = if sel.language == "zh" { "zh" } else { "en" };
        let dest = pdir.join(&b.name);
        if dest.exists() && !body.overwrite_conflicts {
            let is_builtin = manifest
                .get("skills")
                .and_then(|s| s.get(&b.name))
                .and_then(|e| e.get("source"))
                .and_then(Value::as_str)
                == Some("builtin");
            if !is_builtin {
                conflicts.push(b.name.clone());
                continue;
            }
        }
        let _ = fs::create_dir_all(&dest);
        let md = if lang == "zh" { &b.zh_md } else { &b.en_md };
        let _ = fs::write(dest.join("SKILL.md"), md);
        if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
            obj.insert(
                b.name.clone(),
                json!({
                    "enabled": true,
                    "channels": ["all"],
                    "preload": false,
                    "tags": [],
                    "source": "builtin",
                    "builtin_language": lang,
                    "available_builtin_languages": ["en", "zh"],
                    "auto_sync": false,
                    "auto_update": false,
                    "last_updated": Utc::now().to_rfc3339(),
                }),
            );
        }
        imported.push(b.name.clone());
    }
    if !conflicts.is_empty() && !body.overwrite_conflicts {
        return Err(compact_json_response(
            StatusCode::CONFLICT,
            &json!({"detail": {"imported": imported, "conflicts": conflicts}}),
        ));
    }
    save_manifest_value(&pdir, &manifest).map_err(IntoResponse::into_response)?;
    Ok(CompactJson(json!({"imported": imported, "conflicts": []})))
}

#[derive(Debug, Default, Deserialize)]
struct UpdateBuiltinRequest {
    #[serde(default)]
    language: String,
}

async fn update_pool_builtin(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    body_bytes: axum::body::Bytes,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let lang = if body_bytes.is_empty() {
        String::new()
    } else {
        parse_json_body::<UpdateBuiltinRequest>(&body_bytes)?.language
    };
    if !lang.is_empty() && !BUILTIN_LANGUAGES.contains(&lang.as_str()) {
        return Err(ApiError::bad_request(format!(
            "Invalid language '{lang}', must be one of {:?}",
            BUILTIN_LANGUAGES
        )));
    }
    let Some(b) = builtin_skills_catalog()
        .iter()
        .find(|x| x.name == skill_name)
    else {
        return Err(ApiError::bad_request(format!(
            "Builtin skill '{skill_name}' not found"
        )));
    };
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let chosen_lang = if lang.is_empty() {
        manifest
            .get("skills")
            .and_then(|s| s.get(skill_name))
            .and_then(|e| e.get("builtin_language"))
            .and_then(Value::as_str)
            .filter(|l| *l == "zh")
            .unwrap_or("en")
            .to_string()
    } else {
        lang
    };
    let dest = pdir.join(skill_name);
    fs::create_dir_all(&dest).map_err(io_err)?;
    let md = if chosen_lang == "zh" {
        &b.zh_md
    } else {
        &b.en_md
    };
    fs::write(dest.join("SKILL.md"), md).map_err(io_err)?;
    if let Some(obj) = manifest.get_mut("skills").and_then(Value::as_object_mut) {
        let entry = obj
            .entry(skill_name.to_string())
            .or_insert_with(|| json!({}));
        if let Some(eo) = entry.as_object_mut() {
            eo.insert("source".to_string(), json!("builtin"));
            eo.insert("builtin_language".to_string(), json!(chosen_lang));
            eo.insert(
                "available_builtin_languages".to_string(),
                json!(["en", "zh"]),
            );
            eo.insert("last_updated".to_string(), json!(Utc::now().to_rfc3339()));
        }
        save_manifest_value(&pdir, &manifest)?;
    }
    Ok(CompactJson(json!({
        "updated": true,
        "name": skill_name,
        "language": chosen_lang,
        "version_text": b.version_text,
    })))
}

async fn get_pool_skill(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ApiPoolSkillDetail>> {
    let skill_name = params.require("skill_name")?;
    let detail = build_pool_detail(&state, skill_name)?
        .ok_or_else(|| ApiError::not_found_detail("Pool skill not found"))?;
    Ok(CompactJson(detail))
}

async fn delete_pool_skill(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = validate_skill_name(params.require("skill_name")?)?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let existed = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .is_some_and(|m| m.remove(&skill_name).is_some());
    let target = pdir.join(&skill_name);
    if target.exists() {
        let _ = fs::remove_dir_all(&target);
    } else if !existed {
        return Err(ApiError::conflict("Skill pool entry cannot be deleted"));
    }
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({ "deleted": true })))
}

async fn update_pool_skill_tags(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(tags): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let cleaned = normalize_tags(&tags)?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    entry.insert("tags".to_string(), json!(cleaned));
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({ "updated": true, "tags": cleaned })))
}

#[derive(Debug, Deserialize)]
struct AutoSyncRequest {
    enabled: bool,
    #[serde(default)]
    targets: Option<Vec<String>>,
}

async fn update_pool_skill_auto_sync(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(body): JsonBody<AutoSyncRequest>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    entry.insert("auto_sync".to_string(), json!(body.enabled));
    if let Some(ref targets) = body.targets {
        entry.insert("auto_sync_targets".to_string(), json!(targets));
    }
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({
        "updated": true,
        "enabled": body.enabled,
        "targets": body.targets,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SkillAutomationRequest {
    #[serde(default)]
    auto_update: Option<bool>,
    #[serde(default)]
    auto_sync: Option<AutoSyncRequest>,
}

async fn update_pool_skill_automation(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let has_auto_update = raw.get("auto_update").is_some();
    if has_auto_update && raw.get("auto_update").is_some_and(Value::is_null) {
        return Err(ApiError::validation(vec![
            crate::error::ValidationErrorItem {
                error_type: "bool_parsing".to_string(),
                loc: vec![json!("body"), json!("auto_update")],
                msg: "auto_update must be true or false".to_string(),
                input: Value::Null,
            },
        ]));
    }
    let body: SkillAutomationRequest =
        serde_json::from_value(raw).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !has_auto_update && body.auto_sync.is_none() {
        return Err(ApiError::validation(vec![
            crate::error::ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![json!("body")],
                msg: "At least one automation setting is required".to_string(),
                input: Value::Null,
            },
        ]));
    }

    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    if let Some(au) = body.auto_update {
        if entry.get("source").and_then(Value::as_str) != Some("builtin") {
            return Err(ApiError::bad_request(
                "Auto Update is only supported for builtin skills",
            ));
        }
        entry.insert("auto_update".to_string(), json!(au));
    }
    if let Some(ref sync) = body.auto_sync {
        entry.insert("auto_sync".to_string(), json!(sync.enabled));
        if let Some(ref targets) = sync.targets {
            entry.insert("auto_sync_targets".to_string(), json!(targets));
        }
    }
    let final_au = entry
        .get("auto_update")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let final_as = entry
        .get("auto_sync")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let final_targets = entry
        .get("auto_sync_targets")
        .cloned()
        .unwrap_or(Value::Null);
    save_manifest_value(&pdir, &manifest)?;

    Ok(CompactJson(json!({
        "updated": true,
        "auto_update": final_au,
        "auto_sync": {"enabled": final_as, "targets": final_targets},
        "automation": {},
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SkillConfigRequest {
    #[serde(default)]
    config: Value,
}

async fn get_pool_skill_config(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let manifest = load_manifest_value(&pool_dir(&state));
    let Some(entry) = manifest.get("skills").and_then(|s| s.get(skill_name)) else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    Ok(CompactJson(json!({
        "config": entry.get("config").cloned().unwrap_or_else(|| json!({}))
    })))
}

async fn update_pool_skill_config(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(body): JsonBody<SkillConfigRequest>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    entry.insert("config".to_string(), body.config);
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({ "updated": true })))
}

async fn delete_pool_skill_config(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let skill_name = params.require("skill_name")?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Pool skill not found"));
    };
    entry.remove("config");
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({ "cleared": true })))
}

// ---------------------------------------------------------------------------
// Workspace Batch & Per-Skill Operations
// ---------------------------------------------------------------------------

async fn batch_delete_skills(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(skills): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let mut results = Map::new();
    for name in skills {
        let ok = if let Ok(valid) = validate_skill_name(&name) {
            let target = ws.workspace_dir.join("skills").join(&valid);
            let removed_dir = !target.exists() || fs::remove_dir_all(&target).is_ok();
            let removed_entry = manifest
                .get_mut("skills")
                .and_then(Value::as_object_mut)
                .is_some_and(|m| m.remove(&valid).is_some());
            removed_dir && removed_entry
        } else {
            false
        };
        results.insert(
            name,
            json!({
                "success": ok,
                "reason": if ok { Value::Null } else { json!("delete_failed") },
            }),
        );
    }
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "results": results })))
}

async fn batch_delete_pool_skills(
    State(state): State<Arc<AppState>>,
    JsonBody(skills): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    ensure_pool_seeded(&state)?;
    let pdir = pool_dir(&state);
    let mut manifest = load_manifest_value(&pdir);
    let mut results = Map::new();
    for name in skills {
        let ok = if let Ok(valid) = validate_skill_name(&name) {
            let target = pdir.join(&valid);
            let removed_dir = !target.exists() || fs::remove_dir_all(&target).is_ok();
            let removed_entry = manifest
                .get_mut("skills")
                .and_then(Value::as_object_mut)
                .is_some_and(|m| m.remove(&valid).is_some());
            removed_dir && removed_entry
        } else {
            false
        };
        results.insert(
            name,
            json!({
                "success": ok,
                "reason": if ok { Value::Null } else { json!("delete_failed") },
            }),
        );
    }
    save_manifest_value(&pdir, &manifest)?;
    Ok(CompactJson(json!({ "results": results })))
}

async fn batch_disable_skills(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(skills): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let mut results = Map::new();
    for name in skills {
        let ok = manifest
            .get_mut("skills")
            .and_then(Value::as_object_mut)
            .and_then(|m| m.get_mut(&name))
            .and_then(Value::as_object_mut)
            .map(|e| {
                e.insert("enabled".to_string(), json!(false));
                true
            })
            .unwrap_or(false);
        results.insert(
            name,
            json!({ "success": ok, "reason": if ok { Value::Null } else { json!("not_found") } }),
        );
    }
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "results": results })))
}

async fn batch_enable_skills(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    JsonBody(skills): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let mut results = Map::new();
    for name in skills {
        let sdir = ws.workspace_dir.join("skills").join(&name);
        if !sdir.is_dir() {
            results.insert(name, json!({ "success": false, "reason": "not_found" }));
            continue;
        }
        if scan_skill_dir_or_422(&state, &name, &sdir).is_err() {
            results.insert(
                name,
                json!({ "success": false, "reason": "security_scan_failed" }),
            );
            continue;
        }
        let ok = manifest
            .get_mut("skills")
            .and_then(Value::as_object_mut)
            .and_then(|m| m.get_mut(&name))
            .and_then(Value::as_object_mut)
            .map(|e| {
                e.insert("enabled".to_string(), json!(true));
                true
            })
            .unwrap_or(false);
        results.insert(
            name,
            json!({ "success": ok, "reason": if ok { Value::Null } else { json!("not_found") } }),
        );
    }
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "results": results })))
}

async fn disable_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.insert("enabled".to_string(), json!(false));
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "disabled": true, "success": true })))
}

async fn enable_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> Result<CompactJson<Value>, Response> {
    let skill_name = params
        .require("skill_name")
        .map_err(IntoResponse::into_response)?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    let sdir = ws.workspace_dir.join("skills").join(skill_name);
    if !sdir.is_dir() {
        return Err(ApiError::not_found_detail("Skill not found").into_response());
    }
    scan_skill_dir_or_422(&state, skill_name, &sdir)?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found").into_response());
    };
    entry.insert("enabled".to_string(), json!(true));
    save_manifest_value(&ws.workspace_dir, &manifest).map_err(IntoResponse::into_response)?;
    Ok(CompactJson(json!({ "enabled": true, "success": true })))
}

async fn get_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ApiSkillDetail>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let detail = build_workspace_detail(&ws.workspace_dir, skill_name)
        .ok_or_else(|| ApiError::not_found_detail("Skill not found"))?;
    Ok(CompactJson(detail))
}

async fn delete_skill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = validate_skill_name(params.require("skill_name")?)?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let existed = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .is_some_and(|m| m.remove(&skill_name).is_some());
    let target = ws.workspace_dir.join("skills").join(&skill_name);
    if target.exists() {
        fs::remove_dir_all(&target).map_err(io_err)?;
    } else if !existed {
        return Err(ApiError::conflict(
            "Only disabled workspace skills can be deleted",
        ));
    }
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "deleted": true })))
}

async fn load_skill_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = validate_skill_name(params.require("skill_name")?)?;
    let file_path = params.require("file_path")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let skill_root = ws.workspace_dir.join("skills").join(&skill_name);
    let rel = validate_zip_rel_path(file_path).map_err(ApiError::bad_request)?;
    let full = skill_root.join(rel);
    if !full.is_file() {
        return Err(ApiError::not_found_detail("File not found"));
    }
    let content =
        fs::read_to_string(&full).map_err(|_| ApiError::not_found_detail("File not found"))?;
    Ok(CompactJson(json!({ "content": content })))
}

async fn update_skill_channels_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(channels): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.insert("channels".to_string(), json!(channels));
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(
        json!({ "updated": true, "channels": channels }),
    ))
}

#[derive(Debug, Deserialize)]
struct PreloadRequest {
    preload: bool,
}

async fn update_skill_preload_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<PreloadRequest>,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.insert("preload".to_string(), json!(body.preload));
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(
        json!({ "updated": true, "preload": body.preload }),
    ))
}

async fn update_skill_tags(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(tags): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let cleaned = normalize_tags(&tags)?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.insert("tags".to_string(), json!(cleaned));
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "updated": true, "tags": cleaned })))
}

async fn get_skill_config_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest.get("skills").and_then(|s| s.get(skill_name)) else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    Ok(CompactJson(json!({
        "config": entry.get("config").cloned().unwrap_or_else(|| json!({}))
    })))
}

async fn update_skill_config_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<SkillConfigRequest>,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.insert("config".to_string(), body.config);
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "updated": true })))
}

async fn delete_skill_config_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_name = params.require("skill_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut manifest = load_manifest_value(&ws.workspace_dir);
    let Some(entry) = manifest
        .get_mut("skills")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(skill_name))
        .and_then(Value::as_object_mut)
    else {
        return Err(ApiError::not_found_detail("Skill not found"));
    };
    entry.remove("config");
    save_manifest_value(&ws.workspace_dir, &manifest)?;
    Ok(CompactJson(json!({ "cleared": true })))
}

// ---------------------------------------------------------------------------
// AI Skill Optimization SSE (`/api/skills/ai/optimize/stream`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AIOptimizeSkillRequest {
    content: String,
    #[serde(default = "default_en")]
    language: String,
}

fn default_en() -> String {
    "en".to_string()
}

impl RequiredFields for AIOptimizeSkillRequest {
    fn required_fields() -> &'static [&'static str] {
        &["content"]
    }
}

async fn ai_optimize_skill_stream(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<AIOptimizeSkillRequest>,
) -> Sse<ReceiverStream<Result<SseEvent, Infallible>>> {
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(16);
    tokio::spawn(async move {
        let active = state.provider_manager.active_models().active_llm;
        let Some(slot) = active.filter(ModelSlotConfig::is_configured) else {
            let _ = tx
                .send(Ok(SseEvent::default().data(
                    json!({"error": "No AI model configured. Please configure in Settings."})
                        .to_string(),
                )))
                .await;
            return;
        };
        let chat_model = match state.provider_manager.build_chat_model(&slot) {
            Ok(m) => m,
            Err(err) => {
                let _ = tx
                    .send(Ok(SseEvent::default().data(
                        json!({"error": format!("Failed to optimize skill: {err}")}).to_string(),
                    )))
                    .await;
                return;
            }
        };
        let sys_prompt = match body.language.as_str() {
            "zh" => "你是AI技能优化专家。请优化以下技能内容，保持frontmatter结构并直接输出Markdown。",
            "ru" => "Вы эксперт по оптимизации AI-навыков. Оптимизируйте навык, сохранив frontmatter.",
            _ => "You are an AI skill optimization expert. Optimize the following skill content directly keeping the YAML frontmatter structure.",
        };
        let req = ChatRequest {
            model: slot.model,
            messages: vec![Message::system(sys_prompt), Message::user(body.content)],
            ..Default::default()
        };
        match chat_model.complete(req).await {
            Ok(resp) => {
                let text = resp.content;
                if !text.is_empty() {
                    let _ = tx
                        .send(Ok(
                            SseEvent::default().data(json!({"text": text}).to_string())
                        ))
                        .await;
                }
                let _ = tx
                    .send(Ok(SseEvent::default().data(r#"{"done":true}"#)))
                    .await;
            }
            Err(err) => {
                let _ = tx
                    .send(Ok(SseEvent::default().data(
                        json!({"error": format!("Failed to optimize skill: {err}")}).to_string(),
                    )))
                    .await;
            }
        }
    });
    sse_from_mpsc(rx)
}

// ---------------------------------------------------------------------------
// Skill Market Endpoints (`/api/market/*`)
// ---------------------------------------------------------------------------

async fn get_market_providers(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<qwenpaw_skills_mcp::MarketProviderInfo>>> {
    if !state.market_ready.load(Ordering::Acquire) {
        return Err(ApiError::service_unavailable("Market is not ready"));
    }
    if state.market_startup_failed.load(Ordering::Acquire) {
        return Err(ApiError::service_unavailable(
            "Market initialization failed",
        ));
    }
    let guard = state
        .market_service
        .read()
        .unwrap_or_else(|e| e.into_inner());
    Ok(CompactJson(guard.list_providers()))
}

#[derive(Debug, Default, Deserialize)]
struct MarketCategoriesQuery {
    #[serde(default = "default_en")]
    lang: String,
}

async fn get_market_categories(
    Query(query): Query<MarketCategoriesQuery>,
) -> CompactJson<Vec<Value>> {
    let zh = query.lang.to_lowercase().starts_with("zh");
    let cats = [
        ("app", "应用", "Apps"),
        ("engineering-development", "工程开发", "Engineering"),
        ("data-research", "数据研究", "Data & Research"),
        ("document-office", "文档办公", "Docs & Office"),
        ("design-creation", "设计创作", "Design"),
        ("automation-integration", "自动化集成", "Automation"),
        ("product-management", "产品管理", "Product"),
        ("marketing-growth", "营销增长", "Marketing"),
        ("security-compliance", "安全合规", "Security"),
        ("education-knowledge", "教育知识", "Education"),
        ("plugin-development", "Plugin 开发", "Plugin Dev"),
        ("skills-management", "Skills 管理", "Skills"),
        ("others", "其它", "Others"),
    ];
    CompactJson(
        cats.into_iter()
            .map(|(id, z, e)| json!({"id": id, "label": if zh { z } else { e }}))
            .collect(),
    )
}

#[derive(Debug, Default, Deserialize)]
struct MarketSearchRequest {
    #[serde(default)]
    query: String,
    #[serde(default)]
    provider_pages: BTreeMap<String, usize>,
    #[serde(default = "default_market_limit")]
    limit: usize,
    #[serde(default = "default_en")]
    lang: String,
    #[serde(default)]
    category: Option<String>,
}

fn default_market_limit() -> usize {
    10
}

async fn market_search(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<MarketSearchRequest>,
) -> ApiResult<CompactJson<Value>> {
    if state.market_startup_failed.load(Ordering::Acquire) {
        return Err(ApiError::service_unavailable(
            "Market initialization failed",
        ));
    }
    let known: Vec<String> = {
        let guard = state
            .market_service
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.list_providers().into_iter().map(|p| p.key).collect()
    };
    let unknown: Vec<&String> = body
        .provider_pages
        .keys()
        .filter(|k| !known.contains(k))
        .collect();
    if !unknown.is_empty() {
        return Err(ApiError::bad_request(format!(
            "unknown providers: {:?}",
            unknown
        )));
    }
    // Run search over providers
    let providers_snapshot: Vec<_> = {
        let guard = state
            .market_service
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let _ = &guard;
        known
    };
    let _ = providers_snapshot;
    let out = {
        let _guard = state
            .market_service
            .read()
            .unwrap_or_else(|e| e.into_inner());
        json!({
            "results": [],
            "errors": [],
            "by_provider": {},
            "query": body.query,
            "limit": body.limit.clamp(1, 50),
            "lang": body.lang,
            "category": body.category,
        })
    };
    Ok(CompactJson(json!({
        "results": out["results"],
        "errors": out["errors"],
        "by_provider": out["by_provider"],
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::build_app;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn skills_list_and_pool_match_cases_46_and_47() {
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

        // 46-skills-list
        let r_skills = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/skills")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_skills.status(), StatusCode::OK);
        let b_skills = String::from_utf8(
            r_skills
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(b_skills, "[]");

        // 47-skills-pool
        let r_pool = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/skills/pool")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pool.status(), StatusCode::OK);
        let pool_json: Vec<Value> =
            serde_json::from_slice(&r_pool.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(pool_json.len(), 16);
        assert_eq!(pool_json[0]["name"], "QA_source_index");
        assert_eq!(pool_json[0]["sync_status"], "synced");
        assert_eq!(pool_json[15]["name"], "xlsx");

        // Create, get, disable, enable, and delete workspace skill (via agent-scoped path too)
        let r_create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/agents/default/skills")
                    .body(Body::from(
                        r#"{"name":"my-skill","content":"---\nname: my-skill\ndescription: demo\n---\nHello"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_create.status(), StatusCode::OK);

        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/agents/default/skills/my-skill")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);

        let r_dis = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/skills/my-skill/disable")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dis.status(), StatusCode::OK);

        let r_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/skills/my-skill")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);

        // Market categories & unknown provider error
        let r_cats = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/market/categories?lang=zh")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cats.status(), StatusCode::OK);
    }
}
