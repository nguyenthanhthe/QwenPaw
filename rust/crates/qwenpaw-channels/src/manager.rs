//! `ChannelManager`, `ChannelAccessControl` (allowlist/denylist/pending/pairing),
//! bot identity conflict detection, and `ChannelQrSessionStore` with `qrcode` rendering.
//!
//! Mirrors `src/qwenpaw/app/channels/{manager.py, access_control.py, conflict.py, qrcode_sessions.py}`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use qrcode::render::svg;
use qrcode::QrCode;
use qwenpaw_types::constants::resolve_working_dir;
use qwenpaw_types::schemas::{ContentBlock, Message};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::base::{
    Channel, ChannelDescriptor, ChannelHealth, ChannelTarget, QrLoginState, QrStatus,
    WebhookRequest, WebhookResponse,
};
use crate::queue::UnifiedQueueManager;

const ACCESS_CONTROL_FILE: &str = "access_control.json";
const MAX_QR_SESSIONS: usize = 128;
const DEFAULT_QR_SESSION_TTL_SECS: i64 = 300;

fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// ChannelAccessControl (`app/channels/access_control.py`)
// ---------------------------------------------------------------------------

/// Decision returned by [`ChannelAccessControl::check_or_add_pending`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    Allow,
    Blocked,
    Pending,
}

impl AccessDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Blocked => "blocked",
            Self::Pending => "pending",
        }
    }
}

/// A user who messaged the bot before appearing on whitelist or blacklist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingEntry {
    pub user_id: String,
    pub channel: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub first_message: String,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub username: String,
}

/// Per-user metadata stored in whitelist/blacklist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub username: String,
}

/// Per-channel access control lists.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChannelAcl {
    #[serde(default)]
    pub whitelist: BTreeMap<String, UserInfo>,
    #[serde(default)]
    pub blacklist: BTreeMap<String, UserInfo>,
    #[serde(default)]
    pub pending: Vec<PendingEntry>,
}

/// Short-lived pairing code granting whitelist membership when redeemed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCodeRecord {
    pub code: String,
    pub channel: String,
    pub remark: String,
    pub expires_at: DateTime<Utc>,
}

/// Thread-safe persistent store for per-channel allowlist, denylist, pending
/// approvals, and pairing codes (`access_control.json`).
#[derive(Debug)]
pub struct ChannelAccessControl {
    path: PathBuf,
    data: Mutex<BTreeMap<String, ChannelAcl>>,
    pairing_codes: Mutex<HashMap<String, PairingCodeRecord>>,
}

/// Upstream-compatible alias for [`ChannelAccessControl`].
pub type AccessControlStore = ChannelAccessControl;

impl ChannelAccessControl {
    /// Open or initialize `access_control.json` at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let loaded = load_acl_file(&path).unwrap_or_default();
        Self {
            path,
            data: Mutex::new(loaded),
            pairing_codes: Mutex::new(HashMap::new()),
        }
    }

    /// Open `access_control.json` inside `workspace_dir` (or `WORKING_DIR`).
    pub fn for_workspace(workspace_dir: Option<&Path>) -> Self {
        let base = workspace_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(resolve_working_dir);
        Self::new(base.join(ACCESS_CONTROL_FILE))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn save_locked(&self, map: &BTreeMap<String, ChannelAcl>) -> Result<()> {
        let val = serde_json::to_value(map)?;
        write_json_atomic(&self.path, &val, None)?;
        Ok(())
    }

    /// Decide whether `user_id` is allowed, blocked, or newly added to pending.
    pub fn check_or_add_pending(
        &self,
        channel: &str,
        user_id: &str,
        first_message: &str,
        username: &str,
    ) -> AccessDecision {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        if acl.whitelist.contains_key(user_id) {
            return AccessDecision::Allow;
        }
        if acl.blacklist.contains_key(user_id) {
            return AccessDecision::Blocked;
        }
        if !acl
            .pending
            .iter()
            .any(|p| p.user_id == user_id && p.channel == channel)
        {
            let truncated: String = first_message.chars().take(200).collect();
            acl.pending.push(PendingEntry {
                user_id: user_id.to_string(),
                channel: channel.to_string(),
                timestamp: unix_now_f64(),
                first_message: truncated,
                remark: String::new(),
                username: username.to_string(),
            });
            let _ = self.save_locked(&map);
        }
        AccessDecision::Pending
    }

    pub fn is_whitelisted(&self, channel: &str, user_id: &str) -> bool {
        let map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        map.get(channel)
            .is_some_and(|acl| acl.whitelist.contains_key(user_id))
    }

    pub fn is_blacklisted(&self, channel: &str, user_id: &str) -> bool {
        let map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        map.get(channel)
            .is_some_and(|acl| acl.blacklist.contains_key(user_id))
    }

    pub fn get_acl(&self, channel: &str) -> ChannelAcl {
        let map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        map.get(channel).cloned().unwrap_or_default()
    }

    pub fn get_all_acls(&self) -> BTreeMap<String, ChannelAcl> {
        let map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        map.clone()
    }

    pub fn add_to_whitelist(
        &self,
        channel: &str,
        user_id: &str,
        remark: &str,
        username: &str,
    ) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let existing = acl.whitelist.get(user_id).cloned().unwrap_or_default();
        acl.whitelist.insert(
            user_id.to_string(),
            UserInfo {
                remark: if remark.is_empty() {
                    existing.remark
                } else {
                    remark.to_string()
                },
                username: if username.is_empty() {
                    existing.username
                } else {
                    username.to_string()
                },
            },
        );
        acl.blacklist.remove(user_id);
        acl.pending
            .retain(|p| !(p.user_id == user_id && p.channel == channel));
        self.save_locked(&map)
    }

    pub fn remove_from_whitelist(&self, channel: &str, user_id: &str) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(acl) = map.get_mut(channel) {
            acl.whitelist.remove(user_id);
        }
        self.save_locked(&map)
    }

    pub fn set_whitelist(&self, channel: &str, user_ids: &[String]) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let mut next = BTreeMap::new();
        for uid in user_ids {
            let info = acl.whitelist.get(uid).cloned().unwrap_or_default();
            next.insert(uid.clone(), info);
        }
        acl.whitelist = next;
        self.save_locked(&map)
    }

    pub fn add_to_blacklist(
        &self,
        channel: &str,
        user_id: &str,
        remark: &str,
        username: &str,
    ) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let existing = acl.blacklist.get(user_id).cloned().unwrap_or_default();
        acl.blacklist.insert(
            user_id.to_string(),
            UserInfo {
                remark: if remark.is_empty() {
                    existing.remark
                } else {
                    remark.to_string()
                },
                username: if username.is_empty() {
                    existing.username
                } else {
                    username.to_string()
                },
            },
        );
        acl.whitelist.remove(user_id);
        acl.pending
            .retain(|p| !(p.user_id == user_id && p.channel == channel));
        self.save_locked(&map)
    }

    pub fn remove_from_blacklist(&self, channel: &str, user_id: &str) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(acl) = map.get_mut(channel) {
            acl.blacklist.remove(user_id);
        }
        self.save_locked(&map)
    }

    pub fn set_blacklist(&self, channel: &str, user_ids: &[String]) -> Result<()> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let mut next = BTreeMap::new();
        for uid in user_ids {
            let info = acl.blacklist.get(uid).cloned().unwrap_or_default();
            next.insert(uid.clone(), info);
        }
        acl.blacklist = next;
        self.save_locked(&map)
    }

    pub fn get_all_pending(&self) -> Vec<PendingEntry> {
        let map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let mut all: Vec<PendingEntry> = map
            .values()
            .flat_map(|acl| acl.pending.iter().cloned())
            .collect();
        all.sort_by(|a, b| b.timestamp.total_cmp(&a.timestamp));
        all
    }

    pub fn approve_pending(&self, channel: &str, user_id: &str, remark: &str) -> Result<bool> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let mut effective_remark = remark.to_string();
        let mut username = String::new();
        for p in &acl.pending {
            if p.user_id == user_id && p.channel == channel {
                if effective_remark.is_empty() {
                    effective_remark = p.remark.clone();
                }
                username = p.username.clone();
                break;
            }
        }
        acl.pending
            .retain(|p| !(p.user_id == user_id && p.channel == channel));
        acl.whitelist.insert(
            user_id.to_string(),
            UserInfo {
                remark: effective_remark,
                username,
            },
        );
        acl.blacklist.remove(user_id);
        self.save_locked(&map)?;
        Ok(true)
    }

    pub fn deny_pending(&self, channel: &str, user_id: &str, remark: &str) -> Result<bool> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let mut effective_remark = remark.to_string();
        let mut username = String::new();
        for p in &acl.pending {
            if p.user_id == user_id && p.channel == channel {
                if effective_remark.is_empty() {
                    effective_remark = p.remark.clone();
                }
                username = p.username.clone();
                break;
            }
        }
        acl.pending
            .retain(|p| !(p.user_id == user_id && p.channel == channel));
        acl.blacklist.insert(
            user_id.to_string(),
            UserInfo {
                remark: effective_remark,
                username,
            },
        );
        acl.whitelist.remove(user_id);
        self.save_locked(&map)?;
        Ok(true)
    }

    pub fn dismiss_pending(&self, channel: &str, user_id: &str) -> Result<bool> {
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        let before = acl.pending.len();
        acl.pending
            .retain(|p| !(p.user_id == user_id && p.channel == channel));
        if acl.pending.len() < before {
            self.save_locked(&map)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn import_allow_from(&self, channel: &str, allow_from: &HashSet<String>) -> Result<()> {
        if allow_from.is_empty() {
            return Ok(());
        }
        let mut map = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let acl = map.entry(channel.to_string()).or_default();
        for uid in allow_from {
            acl.whitelist.entry(uid.clone()).or_default();
        }
        self.save_locked(&map)
    }

    /// Generate a short-lived pairing code that auto-whitelists the redeeming user.
    pub fn create_pairing_code(
        &self,
        channel: &str,
        remark: &str,
        ttl: Duration,
    ) -> PairingCodeRecord {
        let code = Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase();
        let record = PairingCodeRecord {
            code: code.clone(),
            channel: channel.to_string(),
            remark: remark.to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(ttl.as_secs() as i64),
        };
        let mut codes = self.pairing_codes.lock().unwrap_or_else(|e| e.into_inner());
        codes.insert(code, record.clone());
        record
    }

    /// Redeem a pairing code for `(channel, user_id)`, adding the user to the whitelist.
    pub fn redeem_pairing_code(
        &self,
        channel: &str,
        user_id: &str,
        username: &str,
        code: &str,
    ) -> Result<bool> {
        let normalized = code.trim().to_ascii_uppercase();
        let record = {
            let mut codes = self.pairing_codes.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = codes.get(&normalized) else {
                return Ok(false);
            };
            if rec.channel != channel || rec.expires_at < Utc::now() {
                if rec.expires_at < Utc::now() {
                    codes.remove(&normalized);
                }
                return Ok(false);
            }
            codes.remove(&normalized).expect("checked above")
        };
        self.add_to_whitelist(channel, user_id, &record.remark, username)?;
        Ok(true)
    }
}

fn load_acl_file(path: &Path) -> Option<BTreeMap<String, ChannelAcl>> {
    if !path.is_file() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let raw: BTreeMap<String, Value> = serde_json::from_str(&text).ok()?;
    let mut out = BTreeMap::new();
    for (channel, val) in raw {
        let Some(obj) = val.as_object() else {
            continue;
        };
        let wl = parse_user_map(obj.get("whitelist"));
        let bl = parse_user_map(obj.get("blacklist"));
        let pending = obj
            .get("pending")
            .and_then(|v| serde_json::from_value::<Vec<PendingEntry>>(v.clone()).ok())
            .unwrap_or_default();
        out.insert(
            channel,
            ChannelAcl {
                whitelist: wl,
                blacklist: bl,
                pending,
            },
        );
    }
    Some(out)
}

fn parse_user_map(val: Option<&Value>) -> BTreeMap<String, UserInfo> {
    let mut map = BTreeMap::new();
    let Some(v) = val else {
        return map;
    };
    if let Some(arr) = v.as_array() {
        for item in arr {
            if let Some(uid) = item.as_str() {
                map.insert(uid.to_string(), UserInfo::default());
            }
        }
    } else if let Some(obj) = v.as_object() {
        for (k, entry) in obj {
            if let Ok(info) = serde_json::from_value::<UserInfo>(entry.clone()) {
                map.insert(k.clone(), info);
            } else if let Some(remark) = entry.as_str() {
                map.insert(
                    k.clone(),
                    UserInfo {
                        remark: remark.to_string(),
                        username: String::new(),
                    },
                );
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Bot identity conflict detection (`app/channels/conflict.py`)
// ---------------------------------------------------------------------------

/// Conflict between two agent profiles sharing the same external bot identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelConflict {
    pub channel_name: String,
    pub agent_id: String,
    pub conflicting_agent_id: String,
    pub identity_fields: Vec<String>,
}

/// Identity fields checked per channel matching `app/channels/conflict.py`.
pub fn channel_identity_fields(channel_name: &str) -> Option<&'static [&'static str]> {
    match channel_name {
        "discord" | "telegram" | "slack" | "wechat" => Some(&["bot_token"]),
        "mattermost" => Some(&["url", "bot_token"]),
        "dingtalk" => Some(&["client_id"]),
        "feishu" | "qq" | "yuanbao" => Some(&["app_id"]),
        "wecom" => Some(&["bot_id"]),
        "matrix" => Some(&["homeserver", "user_id"]),
        "voice" => Some(&["phone_number_sid"]),
        "xiaoyi" => Some(&["agent_id"]),
        _ => None,
    }
}

/// Extract a comparable normalized bot identity from a channel config JSON object.
pub fn get_channel_bot_identity(
    channel_name: &str,
    config: &Value,
) -> Option<Vec<(String, String)>> {
    let fields = channel_identity_fields(channel_name)?;
    let obj = config.as_object()?;
    let mut pairs = Vec::with_capacity(fields.len());
    for &field in fields {
        let raw = obj.get(field).and_then(Value::as_str).unwrap_or("").trim();
        let norm = if matches!(field, "homeserver" | "url") {
            raw.trim_end_matches('/').to_string()
        } else {
            raw.to_string()
        };
        if norm.is_empty() {
            return None;
        }
        pairs.push((field.to_string(), norm));
    }
    Some(pairs)
}

/// Detect duplicate bot credentials across `(agent_id, channel_config)` entries.
pub fn detect_channel_conflicts(
    channel_name: &str,
    agent_configs: &BTreeMap<String, Value>,
) -> Vec<ChannelConflict> {
    let mut seen: HashMap<Vec<(String, String)>, String> = HashMap::new();
    let mut conflicts = Vec::new();
    for (agent_id, cfg) in agent_configs {
        if !cfg.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
            continue;
        }
        let Some(identity) = get_channel_bot_identity(channel_name, cfg) else {
            continue;
        };
        if let Some(prev_agent) = seen.get(&identity) {
            conflicts.push(ChannelConflict {
                channel_name: channel_name.to_string(),
                agent_id: agent_id.clone(),
                conflicting_agent_id: prev_agent.clone(),
                identity_fields: identity.iter().map(|(k, _)| k.clone()).collect(),
            });
        } else {
            seen.insert(identity, agent_id.clone());
        }
    }
    conflicts
}

// ---------------------------------------------------------------------------
// QR Code rendering & session custody (`app/channels/qrcode_sessions.py`)
// ---------------------------------------------------------------------------

/// Render a URL/payload into a crisp SVG QR code string via `qrcode`.
pub fn render_qr_svg(data: &str) -> Result<String> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| QwenPawError::Validation(format!("Failed to encode QR code: {e}")))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

/// Render a URL/payload into a compact Unicode block QR code suitable for terminals.
pub fn render_qr_ascii(data: &str) -> Result<String> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| QwenPawError::Validation(format!("Failed to encode QR code: {e}")))?;
    Ok(code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .build())
}

/// Tracked QR authentication session record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QrSessionRecord {
    pub session_id: String,
    pub workspace_id: String,
    pub channel_key: String,
    pub status: QrStatus,
    pub created_at: DateTime<Utc>,
}

/// Bounded in-memory QR login session store (`max_sessions = 128`, TTL = `300s`).
#[derive(Debug)]
pub struct ChannelQrSessionStore {
    sessions: Mutex<BTreeMap<String, QrSessionRecord>>,
    max_sessions: usize,
    ttl_secs: i64,
}

/// Upstream-compatible alias for [`ChannelQrSessionStore`].
pub type ChannelQRCodeSessions = ChannelQrSessionStore;

impl Default for ChannelQrSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelQrSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            max_sessions: MAX_QR_SESSIONS,
            ttl_secs: DEFAULT_QR_SESSION_TTL_SECS,
        }
    }

    pub fn with_ttl_secs(mut self, ttl_secs: i64) -> Self {
        self.ttl_secs = ttl_secs.max(1);
        self
    }

    /// Create a new QR session and pre-render both SVG and terminal ASCII QR images.
    pub fn create_session(
        &self,
        workspace_id: &str,
        channel_key: &str,
        scan_url: &str,
    ) -> Result<QrSessionRecord> {
        let session_id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let expires_at = now + chrono::Duration::seconds(self.ttl_secs);
        let qr_svg = render_qr_svg(scan_url)?;
        let qr_ascii = render_qr_ascii(scan_url)?;

        let record = QrSessionRecord {
            session_id: session_id.clone(),
            workspace_id: workspace_id.to_string(),
            channel_key: channel_key.to_string(),
            status: QrStatus {
                session_id: Some(session_id.clone()),
                state: QrLoginState::Pending,
                scan_url: Some(scan_url.to_string()),
                qr_svg: Some(qr_svg),
                qr_ascii: Some(qr_ascii),
                expires_at: Some(expires_at),
                message: None,
                credentials: BTreeMap::new(),
            },
            created_at: now,
        };

        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        prune_qr_sessions_locked(&mut map, self.max_sessions);
        map.insert(session_id, record.clone());
        Ok(record)
    }

    /// Retrieve a QR session, marking it `Expired` if past its deadline.
    pub fn get_session(&self, session_id: &str) -> Option<QrSessionRecord> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = map.get_mut(session_id)?;
        if matches!(
            rec.status.state,
            QrLoginState::Fetching | QrLoginState::Pending | QrLoginState::Scanned
        ) && rec.status.expires_at.is_some_and(|exp| exp < Utc::now())
        {
            rec.status.state = QrLoginState::Expired;
        }
        Some(rec.clone())
    }

    /// Update state and optional message/credentials on an active QR session.
    pub fn update_status(
        &self,
        session_id: &str,
        state: QrLoginState,
        message: Option<String>,
        credentials: Option<BTreeMap<String, Value>>,
    ) -> Option<QrSessionRecord> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = map.get_mut(session_id)?;
        rec.status.state = state;
        if let Some(m) = message {
            rec.status.message = Some(m);
        }
        if let Some(creds) = credentials {
            rec.status.credentials = creds;
        }
        Some(rec.clone())
    }

    pub fn remove_session(&self, session_id: &str) -> bool {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(session_id).is_some()
    }
}

fn prune_qr_sessions_locked(map: &mut BTreeMap<String, QrSessionRecord>, max_sessions: usize) {
    let now = Utc::now();
    map.retain(|_, rec| {
        rec.status
            .expires_at
            .is_none_or(|exp| exp + chrono::Duration::seconds(60) > now)
    });
    while map.len() >= max_sessions {
        let oldest = map
            .iter()
            .min_by_key(|(_, rec)| rec.created_at)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

// ---------------------------------------------------------------------------
// ChannelManager (`app/channels/manager.py`)
// ---------------------------------------------------------------------------

/// Central registry & lifecycle orchestrator for all active QwenPaw channels.
pub struct ChannelManager {
    channels: RwLock<BTreeMap<String, Arc<dyn Channel>>>,
    access_control: Arc<ChannelAccessControl>,
    qr_sessions: Arc<ChannelQrSessionStore>,
    queue: Option<Arc<UnifiedQueueManager>>,
}

impl std::fmt::Debug for ChannelManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelManager").finish_non_exhaustive()
    }
}

impl ChannelManager {
    pub fn new(access_control: Arc<ChannelAccessControl>) -> Self {
        Self {
            channels: RwLock::new(BTreeMap::new()),
            access_control,
            qr_sessions: Arc::new(ChannelQrSessionStore::new()),
            queue: None,
        }
    }

    pub fn for_workspace(workspace_dir: Option<&Path>) -> Self {
        Self::new(Arc::new(ChannelAccessControl::for_workspace(workspace_dir)))
    }

    pub fn with_queue(mut self, queue: Arc<UnifiedQueueManager>) -> Self {
        self.queue = Some(queue);
        self
    }

    pub fn with_qr_sessions(mut self, qr_sessions: Arc<ChannelQrSessionStore>) -> Self {
        self.qr_sessions = qr_sessions;
        self
    }

    pub fn access_control(&self) -> &Arc<ChannelAccessControl> {
        &self.access_control
    }

    pub fn qr_sessions(&self) -> &Arc<ChannelQrSessionStore> {
        &self.qr_sessions
    }

    pub fn queue(&self) -> Option<&Arc<UnifiedQueueManager>> {
        self.queue.as_ref()
    }

    /// Register (or replace) a channel adapter by its canonical `key()`.
    pub async fn register(&self, channel: Arc<dyn Channel>) {
        let key = channel.key().to_string();
        let mut map = self.channels.write().await;
        map.insert(key, channel);
    }

    /// Remove and return a registered channel adapter.
    pub async fn unregister(&self, key: &str) -> Option<Arc<dyn Channel>> {
        let mut map = self.channels.write().await;
        map.remove(key)
    }

    pub async fn get(&self, key: &str) -> Option<Arc<dyn Channel>> {
        let map = self.channels.read().await;
        map.get(key).cloned()
    }

    pub async fn list_keys(&self) -> Vec<String> {
        let map = self.channels.read().await;
        map.keys().cloned().collect()
    }

    pub async fn list_descriptors(&self) -> Vec<ChannelDescriptor> {
        let map = self.channels.read().await;
        map.values().map(|c| c.descriptor()).collect()
    }

    /// Start one registered channel by key.
    pub async fn start_channel(&self, key: &str) -> Result<()> {
        let ch = self
            .get(key)
            .await
            .ok_or_else(|| QwenPawError::NotFound(format!("Channel '{key}' not registered")))?;
        ch.start().await
    }

    /// Stop one registered channel by key.
    pub async fn stop_channel(&self, key: &str) -> Result<()> {
        let ch = self
            .get(key)
            .await
            .ok_or_else(|| QwenPawError::NotFound(format!("Channel '{key}' not registered")))?;
        ch.stop().await
    }

    /// Start every registered channel, returning per-channel errors (if any).
    pub async fn start_all(&self) -> BTreeMap<String, Result<()>> {
        let list: Vec<(String, Arc<dyn Channel>)> = {
            let map = self.channels.read().await;
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut results = BTreeMap::new();
        for (key, ch) in list {
            results.insert(key, ch.start().await);
        }
        results
    }

    /// Stop every registered channel and drain/stop the unified queue if attached.
    pub async fn stop_all(&self) -> BTreeMap<String, Result<()>> {
        let list: Vec<(String, Arc<dyn Channel>)> = {
            let map = self.channels.read().await;
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut results = BTreeMap::new();
        for (key, ch) in list {
            results.insert(key, ch.stop().await);
        }
        if let Some(ref q) = self.queue {
            let _ = q.stop_all().await;
        }
        results
    }

    /// Stop and restart a registered channel.
    pub async fn restart_channel(&self, key: &str) -> Result<()> {
        let ch = self
            .get(key)
            .await
            .ok_or_else(|| QwenPawError::NotFound(format!("Channel '{key}' not registered")))?;
        let _ = ch.stop().await;
        ch.start().await
    }

    /// Collect live [`ChannelHealth`] across all registered channels.
    pub async fn list_health(&self) -> BTreeMap<String, ChannelHealth> {
        let list: Vec<(String, Arc<dyn Channel>)> = {
            let map = self.channels.read().await;
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut out = BTreeMap::new();
        for (key, ch) in list {
            out.insert(key, ch.health().await);
        }
        out
    }

    /// Send content blocks to a target on a registered channel.
    pub async fn send_to_channel(
        &self,
        channel_key: &str,
        to: &ChannelTarget,
        content: &[ContentBlock],
        meta: &Value,
    ) -> Result<()> {
        let ch = self.get(channel_key).await.ok_or_else(|| {
            QwenPawError::NotFound(format!("Channel '{channel_key}' not registered"))
        })?;
        ch.send(to, content, meta).await
    }

    /// Render and deliver a [`Message`] to a target on a registered channel.
    pub async fn send_message_to_channel(
        &self,
        channel_key: &str,
        to: &ChannelTarget,
        msg: &Message,
    ) -> Result<()> {
        let ch = self.get(channel_key).await.ok_or_else(|| {
            QwenPawError::NotFound(format!("Channel '{channel_key}' not registered"))
        })?;
        ch.on_event_content(to, msg).await
    }

    /// Dispatch an inbound HTTP webhook request to the named channel adapter.
    pub async fn dispatch_webhook(
        &self,
        channel_key: &str,
        req: &WebhookRequest,
    ) -> Result<WebhookResponse> {
        let Some(ch) = self.get(channel_key).await else {
            return Ok(WebhookResponse::not_found(format!(
                "Channel '{channel_key}' not registered"
            )));
        };
        ch.handle_webhook(req).await
    }

    /// Detect duplicate bot credentials across multiple agent profiles.
    pub fn check_conflicts(
        &self,
        channel_name: &str,
        agent_configs: &BTreeMap<String, Value>,
    ) -> Vec<ChannelConflict> {
        detect_channel_conflicts(channel_name, agent_configs)
    }
}

/// Static catalog of all 19 built-in/official channel descriptors.
pub fn builtin_channel_catalog() -> Vec<ChannelDescriptor> {
    vec![
        ChannelDescriptor {
            key: "console".to_string(),
            label: "Console".to_string(),
            description: "Built-in web console SSE and push-message channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "dingtalk".to_string(),
            label: "DingTalk".to_string(),
            description: "DingTalk Stream WebSocket + OpenAPI REST channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["client_id".to_string()],
        },
        ChannelDescriptor {
            key: "feishu".to_string(),
            label: "Feishu / Lark".to_string(),
            description: "Feishu & Lark tenant-token REST + webhook/WS card channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
            supports_streaming: true,
            identity_fields: vec!["app_id".to_string()],
        },
        ChannelDescriptor {
            key: "telegram".to_string(),
            label: "Telegram".to_string(),
            description: "Telegram Bot API long-poll/webhook + media REST channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["bot_token".to_string()],
        },
        ChannelDescriptor {
            key: "discord".to_string(),
            label: "Discord".to_string(),
            description: "Discord Gateway v10 WebSocket + REST channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["bot_token".to_string()],
        },
        ChannelDescriptor {
            key: "slack".to_string(),
            label: "Slack".to_string(),
            description: "Slack Socket Mode WS + Web API + Events webhook channel".to_string(),
            is_builtin: true,
            tier: 1,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["bot_token".to_string()],
        },
        ChannelDescriptor {
            key: "qq".to_string(),
            label: "QQ Bot".to_string(),
            description: "QQ Bot Gateway WS + OpenAPI v2 channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
            supports_streaming: false,
            identity_fields: vec!["app_id".to_string()],
        },
        ChannelDescriptor {
            key: "wecom".to_string(),
            label: "WeCom".to_string(),
            description: "WeCom AI Bot WebSocket + REST callback channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: true,
            supports_streaming: true,
            identity_fields: vec!["bot_id".to_string()],
        },
        ChannelDescriptor {
            key: "wechat".to_string(),
            label: "WeChat".to_string(),
            description: "WeChat iLink HTTP long-poll + QR auth custody channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: true,
            supports_streaming: false,
            identity_fields: vec!["bot_token".to_string()],
        },
        ChannelDescriptor {
            key: "imessage".to_string(),
            label: "iMessage".to_string(),
            description: "iMessage HTTP bridge adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "matrix".to_string(),
            label: "Matrix".to_string(),
            description: "Matrix Client-Server v3 /sync + room send channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec!["homeserver".to_string(), "user_id".to_string()],
        },
        ChannelDescriptor {
            key: "onebot".to_string(),
            label: "OneBot v11".to_string(),
            description: "OneBot v11 WebSocket/HTTP CQ-segment adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "mattermost".to_string(),
            label: "Mattermost".to_string(),
            description: "Mattermost v4 WebSocket + REST posts channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec!["url".to_string(), "bot_token".to_string()],
        },
        ChannelDescriptor {
            key: "mqtt".to_string(),
            label: "MQTT".to_string(),
            description: "Native async MQTT 3.1.1 broker pub/sub channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: false,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "voice".to_string(),
            label: "Voice (Twilio)".to_string(),
            description: "Twilio TwiML XML + Media Streams WebSocket voice channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["phone_number_sid".to_string()],
        },
        ChannelDescriptor {
            key: "sip".to_string(),
            label: "SIP".to_string(),
            description: "RFC 3261 SIP/SDP signaling & RTP negotiation adapter".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "azure_bot".to_string(),
            label: "Azure Bot".to_string(),
            description: "Microsoft Bot Framework v3 Activity webhook + REST channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: false,
            supports_qrcode: false,
            supports_streaming: false,
            identity_fields: vec![],
        },
        ChannelDescriptor {
            key: "xiaoyi".to_string(),
            label: "Huawei Xiaoyi".to_string(),
            description: "Huawei Xiaoyi A2A JSON-RPC 2.0 WebSocket/webhook channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["agent_id".to_string()],
        },
        ChannelDescriptor {
            key: "yuanbao".to_string(),
            label: "Tencent Yuanbao".to_string(),
            description: "Tencent Yuanbao Bot WebSocket + REST envelope channel".to_string(),
            is_builtin: true,
            tier: 2,
            supports_webhook: true,
            supports_websocket: true,
            supports_qrcode: false,
            supports_streaming: true,
            identity_fields: vec!["app_id".to_string()],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn access_control_persists_acl_pending_and_pairing_codes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("access_control.json");
        let acl = ChannelAccessControl::new(&path);

        assert_eq!(
            acl.check_or_add_pending("telegram", "u1", "hello", "alice"),
            AccessDecision::Pending
        );
        assert_eq!(acl.get_all_pending().len(), 1);

        // Approve pending -> moves to whitelist and preserves username
        assert!(acl.approve_pending("telegram", "u1", "VIP").unwrap());
        assert_eq!(
            acl.check_or_add_pending("telegram", "u1", "again", "alice"),
            AccessDecision::Allow
        );
        assert!(acl.is_whitelisted("telegram", "u1"));
        assert_eq!(acl.get_acl("telegram").whitelist["u1"].username, "alice");
        assert_eq!(acl.get_acl("telegram").whitelist["u1"].remark, "VIP");

        // Pairing code redemption
        let pair = acl.create_pairing_code("discord", "paired", Duration::from_secs(60));
        assert!(acl
            .redeem_pairing_code("discord", "u2", "bob", &pair.code)
            .unwrap());
        assert!(acl.is_whitelisted("discord", "u2"));
        // Single-use code cannot be redeemed twice
        assert!(!acl
            .redeem_pairing_code("discord", "u3", "eve", &pair.code)
            .unwrap());

        // Reload from disk verifies atomic JSON persistence
        let reloaded = ChannelAccessControl::new(&path);
        assert!(reloaded.is_whitelisted("telegram", "u1"));
        assert!(reloaded.is_whitelisted("discord", "u2"));
    }

    #[test]
    fn conflict_detection_and_qr_rendering_work() {
        let mut cfgs = BTreeMap::new();
        cfgs.insert(
            "agent-a".to_string(),
            json!({"enabled": true, "homeserver": "https://matrix.org/", "user_id": "@bot:matrix.org"}),
        );
        cfgs.insert(
            "agent-b".to_string(),
            json!({"enabled": true, "homeserver": "https://matrix.org", "user_id": "@bot:matrix.org"}),
        );
        let conflicts = detect_channel_conflicts("matrix", &cfgs);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].channel_name, "matrix");

        let qr_store = ChannelQrSessionStore::new();
        let rec = qr_store
            .create_session(
                "default",
                "wechat",
                "https://liteapp.weixin.qq.com/q/7GiQu1?qrcode=abc",
            )
            .unwrap();
        assert!(rec.status.qr_svg.as_deref().unwrap().contains("<svg"));
        assert!(!rec.status.qr_ascii.as_deref().unwrap().is_empty());
        assert_eq!(rec.status.state, QrLoginState::Pending);

        let updated = qr_store
            .update_status(
                &rec.session_id,
                QrLoginState::Confirmed,
                Some("ok".into()),
                None,
            )
            .unwrap();
        assert_eq!(updated.status.state, QrLoginState::Confirmed);
    }
}
