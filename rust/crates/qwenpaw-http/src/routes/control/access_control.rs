//! Channel access control (`/api/access-control*`, 13 routes) and
//! Mail access control (`/api/mail-access-control*`, 15 routes).
//!
//! Mirrors `src/qwenpaw/app/routers/access_control.py` and
//! `src/qwenpaw/app/routers/mail_access_control.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Extension, Router};
use qwenpaw_agent::Workspace;
use qwenpaw_channels::{ChannelAccessControl, ChannelAcl, PendingEntry};
use qwenpaw_scheduler::{validate_acl_address, AgentMailAcl, MailAccessControl, MailPendingEntry};
use qwenpaw_skills_mcp::PluginStatus;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

// ---------------------------------------------------------------------------
// Sub-routers
// ---------------------------------------------------------------------------

/// 13 Channel Access Control routes mounted under `/api`.
pub fn channel_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/access-control", get(get_all_acls))
        .route("/access-control/pending/all", get(get_all_pending))
        .route("/access-control/pending/approve", post(approve_pending))
        .route("/access-control/pending/deny", post(deny_pending))
        .route("/access-control/pending/dismiss", post(dismiss_pending))
        .route(
            "/access-control/pending/remark",
            post(update_pending_remark),
        )
        .route("/access-control/whitelist/add", post(add_to_whitelist))
        .route(
            "/access-control/whitelist/remove",
            post(remove_from_whitelist),
        )
        .route("/access-control/blacklist/add", post(add_to_blacklist))
        .route(
            "/access-control/blacklist/remove",
            post(remove_from_blacklist),
        )
        .route("/access-control/remark", post(update_remark))
        .route("/access-control/username", post(update_username))
        .route("/access-control/{channel}", get(get_channel_acl))
}

/// 15 Mail Access Control routes mounted under `/api`.
pub fn mail_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/mail-access-control/processing-pauses",
            get(get_mail_processing_pauses),
        )
        .route(
            "/mail-access-control/processing/{agent_id}/resume",
            post(resume_mail_processing),
        )
        .route("/mail-access-control/agents", get(list_mail_agents))
        .route("/mail-access-control", get(get_all_mail_acls))
        .route(
            "/mail-access-control/pending/all",
            get(get_all_mail_pending),
        )
        .route(
            "/mail-access-control/pending/count",
            get(get_mail_pending_count),
        )
        .route(
            "/mail-access-control/pending/approve",
            post(approve_mail_pending),
        )
        .route("/mail-access-control/pending/deny", post(deny_mail_pending))
        .route(
            "/mail-access-control/pending/dismiss",
            post(dismiss_mail_pending),
        )
        .route(
            "/mail-access-control/pending/remark",
            post(update_mail_pending_remark),
        )
        .route(
            "/mail-access-control/whitelist/add",
            post(add_mail_to_whitelist),
        )
        .route(
            "/mail-access-control/whitelist/remove",
            post(remove_mail_from_whitelist),
        )
        .route(
            "/mail-access-control/blacklist/add",
            post(add_mail_to_blacklist),
        )
        .route(
            "/mail-access-control/blacklist/remove",
            post(remove_mail_from_blacklist),
        )
        .route("/mail-access-control/remark", post(update_mail_remark))
}

// ---------------------------------------------------------------------------
// Shared response & overlay helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct StatusOkResponse {
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct StatusCountResponse {
    status: &'static str,
    count: usize,
}

#[derive(Debug, Clone, Default)]
struct PendingOverlay {
    remark: Option<String>,
    username: Option<String>,
}

type ChannelOverlayKey = (PathBuf, String, String);
type ChannelOverlayMap = HashMap<ChannelOverlayKey, PendingOverlay>;
type MailRemarkKey = (PathBuf, String, String);
type MailRemarkMap = HashMap<MailRemarkKey, String>;
type UnloadedMailStoreMap = HashMap<PathBuf, Arc<MailAccessControl>>;

fn channel_pending_overlays() -> &'static Mutex<ChannelOverlayMap> {
    static MAP: OnceLock<Mutex<ChannelOverlayMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn mail_pending_remarks() -> &'static Mutex<MailRemarkMap> {
    static MAP: OnceLock<Mutex<MailRemarkMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn unloaded_mail_stores() -> &'static Mutex<UnloadedMailStoreMap> {
    static MAP: OnceLock<Mutex<UnloadedMailStoreMap>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

// ---------------------------------------------------------------------------
// Channel Access Control DTOs & handlers (`access_control.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ACLActionEntry {
    channel: String,
    user_id: String,
    #[serde(default)]
    remark: String,
    #[serde(default)]
    username: String,
}

#[derive(Debug, Deserialize)]
struct ACLActionBody {
    entries: Vec<ACLActionEntry>,
}

impl RequiredFields for ACLActionBody {
    fn required_fields() -> &'static [&'static str] {
        &["entries"]
    }
}

#[derive(Debug, Deserialize)]
struct UpdateRemarkBody {
    channel: String,
    user_id: String,
    remark: String,
}

impl RequiredFields for UpdateRemarkBody {
    fn required_fields() -> &'static [&'static str] {
        &["channel", "user_id", "remark"]
    }
}

#[derive(Debug, Deserialize)]
struct UpdateUsernameBody {
    channel: String,
    user_id: String,
    username: String,
}

impl RequiredFields for UpdateUsernameBody {
    fn required_fields() -> &'static [&'static str] {
        &["channel", "user_id", "username"]
    }
}

fn apply_channel_pending_overlay(store_path: &Path, entry: &mut PendingEntry) {
    let key = (
        store_path.to_path_buf(),
        entry.channel.clone(),
        entry.user_id.clone(),
    );
    if let Ok(guard) = channel_pending_overlays().lock() {
        if let Some(ov) = guard.get(&key) {
            if let Some(ref r) = ov.remark {
                entry.remark = r.clone();
            }
            if let Some(ref u) = ov.username {
                entry.username = u.clone();
            }
        }
    }
}

fn take_channel_pending_overlay(
    store_path: &Path,
    channel: &str,
    user_id: &str,
) -> Option<PendingOverlay> {
    let key = (
        store_path.to_path_buf(),
        channel.to_string(),
        user_id.to_string(),
    );
    channel_pending_overlays()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&key))
}

fn clear_channel_pending_overlay(store_path: &Path, channel: &str, user_id: &str) {
    let _ = take_channel_pending_overlay(store_path, channel, user_id);
}

fn enabled_acl_channels(state: &AppState, workspace: &Workspace) -> HashSet<String> {
    let mut enabled = HashSet::new();
    let ws_channels = workspace
        .config
        .read()
        .ok()
        .and_then(|cfg| cfg.channels.clone());
    let effective_channels = ws_channels.or_else(|| {
        state
            .config_store
            .load_config()
            .ok()
            .map(|cfg| cfg.channels)
    });
    if let Some(channels) = effective_channels {
        if let Ok(Value::Object(map)) = serde_json::to_value(channels) {
            for (name, val) in map {
                let Some(obj) = val.as_object() else {
                    continue;
                };
                let ch_enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let acl_dm = obj
                    .get("access_control_dm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let acl_group = obj
                    .get("access_control_group")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if ch_enabled && (acl_dm || acl_group) {
                    enabled.insert(name);
                }
            }
        }
    }
    enabled
}

async fn resolve_channel_store(
    state: &AppState,
    headers: &HeaderMap,
    ctx: Option<&Extension<RequestAgentContext>>,
) -> ApiResult<(Arc<Workspace>, Arc<ChannelAccessControl>)> {
    let path_agent_id = ctx.and_then(|Extension(c)| c.path_agent_id.as_deref());
    let ws = resolve_agent_workspace(state, headers, path_agent_id).await?;
    let store = Arc::clone(&ws.channel_acl);
    Ok((ws, store))
}

async fn get_all_acls(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
) -> ApiResult<CompactJson<BTreeMap<String, ChannelAcl>>> {
    let (ws, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let enabled_channels = enabled_acl_channels(&state, &ws);
    let raw_acls = store.get_all_acls();
    let store_path = store.path();

    let mut result = BTreeMap::new();
    for (key, mut data) in raw_acls {
        for p in &mut data.pending {
            apply_channel_pending_overlay(store_path, p);
        }
        let has_data =
            !data.whitelist.is_empty() || !data.blacklist.is_empty() || !data.pending.is_empty();
        if has_data || enabled_channels.contains(&key) {
            result.insert(key, data);
        }
    }
    for ch_name in enabled_channels {
        result.entry(ch_name).or_default();
    }
    Ok(CompactJson(result))
}

async fn get_all_pending(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
) -> ApiResult<CompactJson<Vec<PendingEntry>>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let mut entries = store.get_all_pending();
    for entry in &mut entries {
        apply_channel_pending_overlay(store_path, entry);
    }
    Ok(CompactJson(entries))
}

async fn approve_pending(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let count = body.entries.len();
    for entry in body.entries {
        let ov = take_channel_pending_overlay(store_path, &entry.channel, &entry.user_id);
        let effective_remark = if !entry.remark.is_empty() {
            entry.remark
        } else {
            ov.as_ref()
                .and_then(|o| o.remark.clone())
                .unwrap_or_default()
        };
        store.approve_pending(&entry.channel, &entry.user_id, &effective_remark)?;
        if let Some(username) = ov.and_then(|o| o.username) {
            let acl = store.get_acl(&entry.channel);
            let existing_remark = acl
                .whitelist
                .get(&entry.user_id)
                .map(|u| u.remark.clone())
                .unwrap_or_default();
            if username.is_empty() {
                store.remove_from_whitelist(&entry.channel, &entry.user_id)?;
                store.add_to_whitelist(&entry.channel, &entry.user_id, &existing_remark, "")?;
            } else {
                store.add_to_whitelist(&entry.channel, &entry.user_id, "", &username)?;
            }
        }
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn deny_pending(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let count = body.entries.len();
    for entry in body.entries {
        let ov = take_channel_pending_overlay(store_path, &entry.channel, &entry.user_id);
        let effective_remark = if !entry.remark.is_empty() {
            entry.remark
        } else {
            ov.as_ref()
                .and_then(|o| o.remark.clone())
                .unwrap_or_default()
        };
        store.deny_pending(&entry.channel, &entry.user_id, &effective_remark)?;
        if let Some(username) = ov.and_then(|o| o.username) {
            let acl = store.get_acl(&entry.channel);
            let existing_remark = acl
                .blacklist
                .get(&entry.user_id)
                .map(|u| u.remark.clone())
                .unwrap_or_default();
            if username.is_empty() {
                store.remove_from_blacklist(&entry.channel, &entry.user_id)?;
                store.add_to_blacklist(&entry.channel, &entry.user_id, &existing_remark, "")?;
            } else {
                store.add_to_blacklist(&entry.channel, &entry.user_id, "", &username)?;
            }
        }
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn dismiss_pending(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let count = body.entries.len();
    for entry in body.entries {
        clear_channel_pending_overlay(store_path, &entry.channel, &entry.user_id);
        store.dismiss_pending(&entry.channel, &entry.user_id)?;
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn update_pending_remark(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<UpdateRemarkBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let acl = store.get_acl(&body.channel);
    let found = acl
        .pending
        .iter()
        .any(|p| p.user_id == body.user_id && p.channel == body.channel);
    if !found {
        return Err(ApiError::not_found_detail("Pending entry not found"));
    }
    if let Ok(mut guard) = channel_pending_overlays().lock() {
        let entry = guard
            .entry((store.path().to_path_buf(), body.channel, body.user_id))
            .or_default();
        entry.remark = Some(body.remark);
    }
    Ok(CompactJson(StatusOkResponse { status: "ok" }))
}

async fn add_to_whitelist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let count = body.entries.len();
    for entry in body.entries {
        clear_channel_pending_overlay(store_path, &entry.channel, &entry.user_id);
        store.add_to_whitelist(
            &entry.channel,
            &entry.user_id,
            &entry.remark,
            &entry.username,
        )?;
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn remove_from_whitelist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let count = body.entries.len();
    for entry in body.entries {
        store.remove_from_whitelist(&entry.channel, &entry.user_id)?;
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn add_to_blacklist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let store_path = store.path();
    let count = body.entries.len();
    for entry in body.entries {
        clear_channel_pending_overlay(store_path, &entry.channel, &entry.user_id);
        store.add_to_blacklist(
            &entry.channel,
            &entry.user_id,
            &entry.remark,
            &entry.username,
        )?;
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn remove_from_blacklist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<ACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let count = body.entries.len();
    for entry in body.entries {
        store.remove_from_blacklist(&entry.channel, &entry.user_id)?;
    }
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn update_remark(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<UpdateRemarkBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let acl = store.get_acl(&body.channel);
    if let Some(existing) = acl.whitelist.get(&body.user_id) {
        if body.remark.is_empty() {
            store.remove_from_whitelist(&body.channel, &body.user_id)?;
            store.add_to_whitelist(&body.channel, &body.user_id, "", &existing.username)?;
        } else {
            store.add_to_whitelist(&body.channel, &body.user_id, &body.remark, "")?;
        }
        return Ok(CompactJson(StatusOkResponse { status: "ok" }));
    }
    if let Some(existing) = acl.blacklist.get(&body.user_id) {
        if body.remark.is_empty() {
            store.remove_from_blacklist(&body.channel, &body.user_id)?;
            store.add_to_blacklist(&body.channel, &body.user_id, "", &existing.username)?;
        } else {
            store.add_to_blacklist(&body.channel, &body.user_id, &body.remark, "")?;
        }
        return Ok(CompactJson(StatusOkResponse { status: "ok" }));
    }
    Err(ApiError::not_found_detail("User not found in any list"))
}

async fn update_username(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    ValidatedJson(body): ValidatedJson<UpdateUsernameBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let acl = store.get_acl(&body.channel);
    let mut found = false;

    if let Some(existing) = acl.whitelist.get(&body.user_id) {
        found = true;
        if body.username.is_empty() {
            store.remove_from_whitelist(&body.channel, &body.user_id)?;
            store.add_to_whitelist(&body.channel, &body.user_id, &existing.remark, "")?;
        } else {
            store.add_to_whitelist(&body.channel, &body.user_id, "", &body.username)?;
        }
    }
    if let Some(existing) = acl.blacklist.get(&body.user_id) {
        found = true;
        if body.username.is_empty() {
            store.remove_from_blacklist(&body.channel, &body.user_id)?;
            store.add_to_blacklist(&body.channel, &body.user_id, &existing.remark, "")?;
        } else {
            store.add_to_blacklist(&body.channel, &body.user_id, "", &body.username)?;
        }
    }
    if acl
        .pending
        .iter()
        .any(|p| p.user_id == body.user_id && p.channel == body.channel)
    {
        found = true;
        if let Ok(mut guard) = channel_pending_overlays().lock() {
            let entry = guard
                .entry((store.path().to_path_buf(), body.channel, body.user_id))
                .or_default();
            entry.username = Some(body.username);
        }
    }

    if !found {
        return Err(ApiError::not_found_detail("User not found in any list"));
    }
    Ok(CompactJson(StatusOkResponse { status: "ok" }))
}

async fn get_channel_acl(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    AxumPath(channel): AxumPath<String>,
) -> ApiResult<CompactJson<ChannelAcl>> {
    let (_, store) = resolve_channel_store(&state, &headers, ctx.as_ref()).await?;
    let mut acl = store.get_acl(&channel);
    let store_path = store.path();
    for p in &mut acl.pending {
        apply_channel_pending_overlay(store_path, p);
    }
    Ok(CompactJson(acl))
}

// ---------------------------------------------------------------------------
// Mail Access Control DTOs & handlers (`mail_access_control.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MailACLEntry {
    agent_id: String,
    address: String,
    #[serde(default)]
    remark: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MailACLActionBody {
    entries: Vec<MailACLEntry>,
}

impl RequiredFields for MailACLActionBody {
    fn required_fields() -> &'static [&'static str] {
        &["entries"]
    }
}

#[derive(Debug, Deserialize)]
struct MailACLRemarkBody {
    agent_id: String,
    address: String,
    remark: String,
}

impl RequiredFields for MailACLRemarkBody {
    fn required_fields() -> &'static [&'static str] {
        &["agent_id", "address", "remark"]
    }
}

#[derive(Debug, Deserialize)]
struct MailProcessingResumeBody {
    pause_id: String,
}

impl RequiredFields for MailProcessingResumeBody {
    fn required_fields() -> &'static [&'static str] {
        &["pause_id"]
    }
}

#[derive(Debug, Serialize)]
struct MailAgentsResponse {
    agents: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MailPendingCountResponse {
    count: usize,
}

fn require_mail_mcp(state: &AppState) -> ApiResult<()> {
    if let Ok(reg) = state.plugin_registry.read() {
        if let Some(info) = reg.get("qwenpaw-mcp") {
            if !info.enabled || info.status == PluginStatus::Error {
                return Err(ApiError::new(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "code": "mcp_plugin_unavailable",
                        "message": "MCP plugin is unavailable",
                    }),
                ));
            }
        }
    }
    Ok(())
}

fn agent_mail_acl_enabled(state: &AppState, agent_id: &str, workspace_dir: &Path) -> bool {
    let Ok(agent_cfg) = state
        .config_store
        .load_agent_config(agent_id, workspace_dir)
    else {
        return false;
    };
    let Some(mail) = agent_cfg.mail else {
        return false;
    };
    let Some(push) = mail.push else {
        return false;
    };
    push.mode != "off" && push.access_control_enabled
}

async fn resolve_mail_store(
    state: &AppState,
    agent_id: &str,
) -> ApiResult<Option<Arc<MailAccessControl>>> {
    if let Some(ws) = state.multi_agent_manager.get_loaded_agent(agent_id).await {
        return Ok(Some(Arc::clone(&ws.mail_acl)));
    }
    let cfg = state.config_store.load_config()?;
    let Some(agent_ref) = cfg.agents.profiles.get(agent_id) else {
        return Ok(None);
    };
    let path = PathBuf::from(&agent_ref.workspace_dir).join("mail_acl.json");
    let mut cache = unloaded_mail_stores()
        .lock()
        .map_err(|_| ApiError::internal("mail store cache lock poisoned"))?;
    if let Some(existing) = cache.get(&path) {
        return Ok(Some(Arc::clone(existing)));
    }
    let store = Arc::new(MailAccessControl::new(&path)?);
    cache.insert(path, Arc::clone(&store));
    Ok(Some(store))
}

async fn iter_mail_agent_stores(
    state: &AppState,
) -> ApiResult<Vec<(String, Arc<MailAccessControl>)>> {
    let cfg = state.config_store.load_config()?;
    let mut stores = Vec::new();
    for (agent_id, agent_ref) in &cfg.agents.profiles {
        if !agent_ref.enabled {
            continue;
        }
        let ws_dir = PathBuf::from(&agent_ref.workspace_dir);
        let acl_enabled =
            if let Some(ws) = state.multi_agent_manager.get_loaded_agent(agent_id).await {
                ws.config.read().ok().is_some_and(|c| {
                    c.mail
                        .as_ref()
                        .and_then(|m| m.push.as_ref())
                        .is_some_and(|p| p.mode != "off" && p.access_control_enabled)
                }) || agent_mail_acl_enabled(state, agent_id, &ws_dir)
            } else {
                agent_mail_acl_enabled(state, agent_id, &ws_dir)
            };
        if !acl_enabled {
            continue;
        }
        if let Some(store) = resolve_mail_store(state, agent_id).await? {
            stores.push((agent_id.clone(), store));
        }
    }
    Ok(stores)
}

fn require_valid_mail_addresses(entries: &[MailACLEntry]) -> ApiResult<()> {
    for entry in entries {
        if let Err(err) = validate_acl_address(&entry.address) {
            return Err(ApiError::bad_request(err.to_string()));
        }
    }
    Ok(())
}

fn apply_mail_pending_remark(store_path: &Path, entry: &mut MailPendingEntry) {
    let key = (
        store_path.to_path_buf(),
        entry.agent_id.clone(),
        entry.sender_address.clone(),
    );
    if let Ok(guard) = mail_pending_remarks().lock() {
        if let Some(remark) = guard.get(&key) {
            entry.remark = remark.clone();
        }
    }
}

fn take_mail_pending_remark(store_path: &Path, agent_id: &str, address: &str) -> Option<String> {
    let key = (
        store_path.to_path_buf(),
        agent_id.to_string(),
        address.trim().to_lowercase(),
    );
    mail_pending_remarks()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&key))
}

async fn mark_read_by_acl_sender(state: &AppState, agent_id: &str, sender_address: &str) {
    let needle = sender_address.trim().to_lowercase();
    if agent_id.is_empty() || needle.is_empty() {
        return;
    }
    if let Some(ws) = state.multi_agent_manager.get_loaded_agent(agent_id).await {
        if let Ok(events) = ws
            .inbox_store
            .list_events(500, 0, None, None, Some(agent_id), true)
        {
            let ids: Vec<String> = events
                .into_iter()
                .filter(|ev| {
                    ev.payload.get("acl_status").and_then(Value::as_str) == Some("pending")
                        && ev
                            .payload
                            .get("acl_sender_address")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.trim().to_lowercase() == needle)
                })
                .map(|ev| ev.id)
                .collect();
            if !ids.is_empty() {
                let _ = ws.inbox_store.mark_read(&ids);
            }
        }
    }
    if let Ok(events) = state
        .inbox
        .list_events(500, 0, None, None, Some(agent_id), true)
    {
        let ids: Vec<String> = events
            .into_iter()
            .filter(|ev| {
                ev.payload.get("acl_status").and_then(Value::as_str) == Some("pending")
                    && ev
                        .payload
                        .get("acl_sender_address")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.trim().to_lowercase() == needle)
            })
            .map(|ev| ev.id)
            .collect();
        if !ids.is_empty() {
            let _ = state.inbox.mark_read(&ids);
        }
    }
}

async fn get_mail_processing_pauses(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<Value>>> {
    let cfg = state.config_store.load_config()?;
    let mut pauses = Vec::new();
    for agent_id in cfg.agents.profiles.keys() {
        let Some(ws) = state.multi_agent_manager.get_loaded_agent(agent_id).await else {
            continue;
        };
        let mon_opt = ws.mail_monitor.read().await.clone();
        if let Some(mon) = mon_opt {
            if mon.is_paused() {
                let st = mon.status();
                pauses.push(json!({
                    "agent_id": agent_id,
                    "pause_id": agent_id,
                    "reason": st.last_error.unwrap_or_else(|| "paused".to_string()),
                    "count": st.processed_count,
                    "notified": true,
                }));
            }
        }
    }
    Ok(CompactJson(pauses))
}

async fn resume_mail_processing(
    State(state): State<Arc<AppState>>,
    AxumPath(agent_id): AxumPath<String>,
    ValidatedJson(body): ValidatedJson<MailProcessingResumeBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    require_mail_mcp(&state)?;
    let trimmed = body.pause_id.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: if trimmed.is_empty() {
                "string_too_short"
            } else {
                "string_too_long"
            }
            .to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("pause_id".to_string()),
            ],
            msg: "pause_id must be between 1 and 128 characters".to_string(),
            input: Value::String(body.pause_id),
        }]));
    }

    let Some(ws) = state.multi_agent_manager.get_loaded_agent(&agent_id).await else {
        return Err(ApiError::conflict(
            "Mail processing pause changed or monitor is not running",
        ));
    };
    let mon_opt = ws.mail_monitor.read().await.clone();
    let Some(mon) = mon_opt else {
        return Err(ApiError::conflict(
            "Mail processing pause changed or monitor is not running",
        ));
    };
    if !mon.is_paused() {
        return Err(ApiError::conflict(
            "Mail processing pause changed or monitor is not running",
        ));
    }
    mon.resume();
    let _ = mon.replay_approved().await;
    Ok(CompactJson(StatusOkResponse { status: "ok" }))
}

async fn list_mail_agents(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<MailAgentsResponse>> {
    let stores = iter_mail_agent_stores(&state).await?;
    let agents = stores.into_iter().map(|(id, _)| id).collect();
    Ok(CompactJson(MailAgentsResponse { agents }))
}

async fn get_all_mail_acls(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<BTreeMap<String, AgentMailAcl>>> {
    let stores = iter_mail_agent_stores(&state).await?;
    let mut out = BTreeMap::new();
    for (agent_id, store) in stores {
        let mut acl = store.get_acl(&agent_id);
        let store_path = store.path();
        for p in &mut acl.pending {
            apply_mail_pending_remark(store_path, p);
        }
        out.insert(agent_id, acl);
    }
    Ok(CompactJson(out))
}

async fn get_all_mail_pending(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Vec<MailPendingEntry>>> {
    let stores = iter_mail_agent_stores(&state).await?;
    let mut all = Vec::new();
    for (agent_id, store) in stores {
        let store_path = store.path();
        let mut pending = store.get_acl(&agent_id).pending;
        for entry in &mut pending {
            apply_mail_pending_remark(store_path, entry);
        }
        all.extend(pending);
    }
    all.sort_by(|a, b| b.timestamp.total_cmp(&a.timestamp));
    Ok(CompactJson(all))
}

async fn get_mail_pending_count(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<MailPendingCountResponse>> {
    let stores = iter_mail_agent_stores(&state).await?;
    let mut count = 0usize;
    for (agent_id, store) in stores {
        count += store.get_acl(&agent_id).pending.len();
    }
    Ok(CompactJson(MailPendingCountResponse { count }))
}

async fn approve_mail_pending(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    require_mail_mcp(&state)?;
    require_valid_mail_addresses(&body.entries)?;

    let mut approved_count = 0usize;
    for entry in &body.entries {
        let Some(store) = resolve_mail_store(&state, &entry.agent_id).await? else {
            continue;
        };
        let norm_addr = entry.address.trim().to_lowercase();
        let existing_pending = store
            .get_acl(&entry.agent_id)
            .pending
            .into_iter()
            .find(|p| p.sender_address == norm_addr);
        let overlay_remark = take_mail_pending_remark(store.path(), &entry.agent_id, &norm_addr);
        let effective_remark = entry
            .remark
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(overlay_remark)
            .or_else(|| existing_pending.as_ref().map(|p| p.remark.clone()))
            .unwrap_or_default();

        let moved = store.approve_pending(&entry.agent_id, &norm_addr, &effective_remark)?;
        approved_count += 1;
        mark_read_by_acl_sender(&state, &entry.agent_id, &norm_addr).await;

        if moved {
            if let Some(ws) = state
                .multi_agent_manager
                .get_loaded_agent(&entry.agent_id)
                .await
            {
                let mon_opt = ws.mail_monitor.read().await.clone();
                if let Some(mon) = mon_opt {
                    let _ = mon.replay_approved().await;
                }
            }
        }
    }

    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count: approved_count,
    }))
}

async fn deny_mail_pending(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    require_valid_mail_addresses(&body.entries)?;

    let mut denied_count = 0usize;
    for entry in &body.entries {
        let Some(store) = resolve_mail_store(&state, &entry.agent_id).await? else {
            continue;
        };
        let norm_addr = entry.address.trim().to_lowercase();
        let existing_pending = store
            .get_acl(&entry.agent_id)
            .pending
            .into_iter()
            .find(|p| p.sender_address == norm_addr);
        let overlay_remark = take_mail_pending_remark(store.path(), &entry.agent_id, &norm_addr);
        let effective_remark = entry
            .remark
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(overlay_remark)
            .or_else(|| existing_pending.as_ref().map(|p| p.remark.clone()))
            .unwrap_or_default();

        store.reject_pending(&entry.agent_id, &norm_addr, &effective_remark)?;
        if let Some(pending) = existing_pending {
            if !pending.display_name.is_empty() {
                let _ = store.add_to_blacklist(
                    &entry.agent_id,
                    &norm_addr,
                    &effective_remark,
                    &pending.display_name,
                );
            }
        }
        denied_count += 1;
        mark_read_by_acl_sender(&state, &entry.agent_id, &norm_addr).await;
    }

    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count: denied_count,
    }))
}

async fn dismiss_mail_pending(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let mut dismissed_count = 0usize;
    for entry in &body.entries {
        let Some(store) = resolve_mail_store(&state, &entry.agent_id).await? else {
            continue;
        };
        let norm_addr = entry.address.trim().to_lowercase();
        let _ = take_mail_pending_remark(store.path(), &entry.agent_id, &norm_addr);
        let acl = store.get_acl(&entry.agent_id);
        let was_pending = acl.pending.iter().any(|p| p.sender_address == norm_addr);
        if was_pending && validate_acl_address(&norm_addr).is_ok() {
            let was_blacklisted = acl.blacklist.contains_key(&norm_addr);
            store.add_to_blacklist(&entry.agent_id, &norm_addr, "", "")?;
            if !was_blacklisted {
                store.remove_from_blacklist(&entry.agent_id, &norm_addr)?;
            }
        }
        dismissed_count += 1;
        mark_read_by_acl_sender(&state, &entry.agent_id, &norm_addr).await;
    }

    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count: dismissed_count,
    }))
}

async fn update_mail_pending_remark(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLRemarkBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    let Some(store) = resolve_mail_store(&state, &body.agent_id).await? else {
        return Err(ApiError::not_found_detail("Pending entry not found"));
    };
    let norm_addr = body.address.trim().to_lowercase();
    let found = store
        .get_acl(&body.agent_id)
        .pending
        .iter()
        .any(|p| p.sender_address == norm_addr);
    if !found {
        return Err(ApiError::not_found_detail("Pending entry not found"));
    }
    if let Ok(mut guard) = mail_pending_remarks().lock() {
        guard.insert(
            (store.path().to_path_buf(), body.agent_id, norm_addr),
            body.remark,
        );
    }
    Ok(CompactJson(StatusOkResponse { status: "ok" }))
}

async fn mutate_mail_list(
    state: &AppState,
    entries: &[MailACLEntry],
    action: &str,
    broadcast: bool,
) -> ApiResult<usize> {
    let mut broadcast_targets: Option<Vec<(String, Arc<MailAccessControl>)>> = None;
    let mut count = 0usize;

    for entry in entries {
        let targets = if broadcast && entry.agent_id.is_empty() {
            if broadcast_targets.is_none() {
                broadcast_targets = Some(iter_mail_agent_stores(state).await?);
            }
            broadcast_targets.clone().unwrap_or_default()
        } else {
            match resolve_mail_store(state, &entry.agent_id).await? {
                Some(store) => vec![(entry.agent_id.clone(), store)],
                None => Vec::new(),
            }
        };

        for (agent_id, store) in targets {
            let remark = entry.remark.as_deref().unwrap_or("");
            let display_name = entry.display_name.as_deref().unwrap_or("");
            match action {
                "whitelist_add" => {
                    let _ = take_mail_pending_remark(store.path(), &agent_id, &entry.address);
                    store.add_to_whitelist(&agent_id, &entry.address, remark, display_name)?;
                    count += 1;
                }
                "whitelist_remove" => {
                    store.remove_from_whitelist(&agent_id, &entry.address)?;
                    count += 1;
                }
                "blacklist_add" => {
                    let _ = take_mail_pending_remark(store.path(), &agent_id, &entry.address);
                    store.add_to_blacklist(&agent_id, &entry.address, remark, display_name)?;
                    count += 1;
                }
                "blacklist_remove" => {
                    store.remove_from_blacklist(&agent_id, &entry.address)?;
                    count += 1;
                }
                _ => {}
            }
        }
    }

    Ok(count)
}

async fn add_mail_to_whitelist(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    require_valid_mail_addresses(&body.entries)?;
    let count = mutate_mail_list(&state, &body.entries, "whitelist_add", true).await?;
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn remove_mail_from_whitelist(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let count = mutate_mail_list(&state, &body.entries, "whitelist_remove", false).await?;
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn add_mail_to_blacklist(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    require_valid_mail_addresses(&body.entries)?;
    let count = mutate_mail_list(&state, &body.entries, "blacklist_add", true).await?;
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn remove_mail_from_blacklist(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLActionBody>,
) -> ApiResult<CompactJson<StatusCountResponse>> {
    let count = mutate_mail_list(&state, &body.entries, "blacklist_remove", false).await?;
    Ok(CompactJson(StatusCountResponse {
        status: "ok",
        count,
    }))
}

async fn update_mail_remark(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<MailACLRemarkBody>,
) -> ApiResult<CompactJson<StatusOkResponse>> {
    let Some(store) = resolve_mail_store(&state, &body.agent_id).await? else {
        return Err(ApiError::not_found_detail("Address not found in any list"));
    };
    let norm_addr = body.address.trim().to_lowercase();
    let acl = store.get_acl(&body.agent_id);

    if let Some(existing) = acl.whitelist.get(&norm_addr) {
        if body.remark.is_empty() {
            store.remove_from_whitelist(&body.agent_id, &norm_addr)?;
            store.add_to_whitelist(&body.agent_id, &norm_addr, "", &existing.display_name)?;
        } else {
            store.add_to_whitelist(&body.agent_id, &norm_addr, &body.remark, "")?;
        }
        return Ok(CompactJson(StatusOkResponse { status: "ok" }));
    }
    if let Some(existing) = acl.blacklist.get(&norm_addr) {
        if body.remark.is_empty() {
            store.remove_from_blacklist(&body.agent_id, &norm_addr)?;
            store.add_to_blacklist(&body.agent_id, &norm_addr, "", &existing.display_name)?;
        } else {
            store.add_to_blacklist(&body.agent_id, &norm_addr, &body.remark, "")?;
        }
        return Ok(CompactJson(StatusOkResponse { status: "ok" }));
    }
    Err(ApiError::not_found_detail("Address not found in any list"))
}
