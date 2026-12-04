//! Chat specifications, chat groups, transcript pagination, and registry file DTOs.
//!
//! Mirrors `src/qwenpaw/app/chats/models.py` and
//! `src/qwenpaw/app/chats/transcript_models.py`.

#![forbid(unsafe_code)]

use crate::channel::DEFAULT_CHANNEL;
use crate::errors::{QwenPawError, Result};
use crate::schemas::Message;
use chrono::{DateTime, Utc};
use serde::de::Error as DeError;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Constants & Enums
// ---------------------------------------------------------------------------

pub const DEFAULT_CHAT_GROUP_ID: &str = "default";
pub const CRON_CHAT_GROUP_ID: &str = "cron";
pub const SUBAGENT_CHAT_GROUP_ID: &str = "subagents";
pub const CHAT_NAME_MAX_LENGTH: usize = 500;
pub const CHAT_GROUP_NAME_MAX_LENGTH: usize = 64;
pub const STORAGE_ID_MAX_LENGTH: usize = 251;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSource {
    #[default]
    Chat,
    Cron,
    Subagent,
}

impl SessionSource {
    /// Return the built-in Console group ID corresponding to this session source.
    pub fn default_group_id(self) -> &'static str {
        match self {
            Self::Chat => DEFAULT_CHAT_GROUP_ID,
            Self::Cron => CRON_CHAT_GROUP_ID,
            Self::Subagent => SUBAGENT_CHAT_GROUP_ID,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatGroupKind {
    Default,
    Cron,
    Subagents,
    #[default]
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchFailureReason {
    NotFound,
    InProgress,
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Truncate a chat name to at most `CHAT_NAME_MAX_LENGTH` Unicode scalar values.
pub fn truncate_chat_name(value: &str) -> String {
    value.chars().take(CHAT_NAME_MAX_LENGTH).collect()
}

/// Check whether `name` is a Windows reserved device filename (case-insensitive).
pub fn is_windows_reserved_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a chat `storage_id` against pattern `^[A-Za-z0-9][A-Za-z0-9_-]*$`,
/// length `1..=251`, and Windows reserved filenames.
pub fn validate_storage_id(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > STORAGE_ID_MAX_LENGTH {
        return Err(QwenPawError::Validation(
            "storage_id must be between 1 and 251 characters".to_string(),
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(QwenPawError::Validation(
            "storage_id must match ^[A-Za-z0-9][A-Za-z0-9_-]*$".to_string(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(QwenPawError::Validation(
            "storage_id must match ^[A-Za-z0-9][A-Za-z0-9_-]*$".to_string(),
        ));
    }
    if is_windows_reserved_name(value) {
        return Err(QwenPawError::Validation(
            "storage_id is a reserved filename".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn default_uuid_str() -> String {
    Uuid::new_v4().to_string()
}

fn default_chat_name() -> String {
    "New Chat".to_string()
}

fn default_channel_name() -> String {
    DEFAULT_CHANNEL.to_string()
}

fn default_status_idle() -> String {
    "idle".to_string()
}

fn default_chats_version() -> u32 {
    1
}

// ---------------------------------------------------------------------------
// ChatGroup
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatGroup {
    pub id: String,
    pub name: String,
    pub order: u64,
    pub kind: ChatGroupKind,
    pub source: Option<SessionSource>,
    pub pinned: bool,
}

#[derive(Deserialize)]
struct ChatGroupWire {
    #[serde(default = "default_uuid_str")]
    id: String,
    name: String,
    #[serde(default)]
    order: u64,
    #[serde(default)]
    kind: ChatGroupKind,
    #[serde(default)]
    source: Option<SessionSource>,
    #[serde(default)]
    pinned: bool,
}

impl<'de> Deserialize<'de> for ChatGroup {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatGroupWire::deserialize(deserializer)?;
        let len = wire.name.chars().count();
        if !(1..=CHAT_GROUP_NAME_MAX_LENGTH).contains(&len) {
            return Err(DeError::custom(
                "ChatGroup name must be between 1 and 64 characters",
            ));
        }
        Ok(Self {
            id: wire.id,
            name: wire.name,
            order: wire.order,
            kind: wire.kind,
            source: wire.source,
            pinned: wire.pinned,
        })
    }
}

/// Return source-driven built-in chat groups matching Python `default_chat_groups()`.
pub fn default_chat_groups() -> Vec<ChatGroup> {
    vec![
        ChatGroup {
            id: DEFAULT_CHAT_GROUP_ID.to_string(),
            name: "Uncategorized".to_string(),
            order: 0,
            kind: ChatGroupKind::Default,
            source: Some(SessionSource::Chat),
            pinned: false,
        },
        ChatGroup {
            id: CRON_CHAT_GROUP_ID.to_string(),
            name: "Scheduled tasks".to_string(),
            order: 1,
            kind: ChatGroupKind::Cron,
            source: Some(SessionSource::Cron),
            pinned: false,
        },
        ChatGroup {
            id: SUBAGENT_CHAT_GROUP_ID.to_string(),
            name: "Subagents".to_string(),
            order: 2,
            kind: ChatGroupKind::Subagents,
            source: Some(SessionSource::Subagent),
            pinned: false,
        },
    ]
}

// ---------------------------------------------------------------------------
// ChatSpec
// ---------------------------------------------------------------------------

/// Chat specification with UUID identifier and immutable validated `storage_id`.
///
/// Serializes the computed `"archived"` field (`archived_at.is_some()`) to match
/// Pydantic's `@computed_field` output byte-for-byte.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatSpec {
    pub id: String,
    pub storage_id: String,
    pub name: String,
    pub session_id: String,
    pub user_id: String,
    pub channel: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_finished_at: Option<DateTime<Utc>>,
    pub meta: BTreeMap<String, Value>,
    pub status: String,
    pub pinned: bool,
    pub archived_at: Option<DateTime<Utc>>,
    pub source: SessionSource,
    pub group_id: Option<String>,
    pub parent_session_id: Option<String>,
    pub root_session_id: Option<String>,
    pub parent_chat_id: Option<String>,
    pub fork_name_root_id: Option<String>,
    pub fork_turn_id: Option<String>,
    pub fork_turn_seq: Option<u64>,
}

impl ChatSpec {
    /// Construct a new `ChatSpec` with a generated UUIDv4 for both `id` and `storage_id`.
    pub fn new(session_id: impl Into<String>, user_id: impl Into<String>) -> Self {
        let id = default_uuid_str();
        let now = Utc::now();
        Self {
            storage_id: id.clone(),
            id,
            name: default_chat_name(),
            session_id: session_id.into(),
            user_id: user_id.into(),
            channel: default_channel_name(),
            created_at: now,
            updated_at: now,
            last_finished_at: None,
            meta: BTreeMap::new(),
            status: default_status_idle(),
            pinned: false,
            archived_at: None,
            source: SessionSource::Chat,
            group_id: None,
            parent_session_id: None,
            root_session_id: None,
            parent_chat_id: None,
            fork_name_root_id: None,
            fork_turn_id: None,
            fork_turn_seq: None,
        }
    }

    /// Derived archived flag (`archived_at.is_some()`).
    pub fn archived(&self) -> bool {
        self.archived_at.is_some()
    }

    /// Validate fields (`storage_id`, `fork_turn_seq`) and cap `name` length.
    pub fn validate(&mut self) -> Result<()> {
        validate_storage_id(&self.storage_id)?;
        if let Some(seq) = self.fork_turn_seq {
            if seq < 1 {
                return Err(QwenPawError::Validation(
                    "fork_turn_seq must be >= 1".to_string(),
                ));
            }
        }
        self.name = truncate_chat_name(&self.name);
        Ok(())
    }
}

impl Serialize for ChatSpec {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut s = serializer.serialize_struct("ChatSpec", 22)?;
        s.serialize_field("id", &self.id)?;
        s.serialize_field("storage_id", &self.storage_id)?;
        s.serialize_field("name", &self.name)?;
        s.serialize_field("session_id", &self.session_id)?;
        s.serialize_field("user_id", &self.user_id)?;
        s.serialize_field("channel", &self.channel)?;
        s.serialize_field("created_at", &self.created_at)?;
        s.serialize_field("updated_at", &self.updated_at)?;
        s.serialize_field("last_finished_at", &self.last_finished_at)?;
        s.serialize_field("meta", &self.meta)?;
        s.serialize_field("status", &self.status)?;
        s.serialize_field("pinned", &self.pinned)?;
        s.serialize_field("archived_at", &self.archived_at)?;
        s.serialize_field("source", &self.source)?;
        s.serialize_field("group_id", &self.group_id)?;
        s.serialize_field("parent_session_id", &self.parent_session_id)?;
        s.serialize_field("root_session_id", &self.root_session_id)?;
        s.serialize_field("parent_chat_id", &self.parent_chat_id)?;
        s.serialize_field("fork_name_root_id", &self.fork_name_root_id)?;
        s.serialize_field("fork_turn_id", &self.fork_turn_id)?;
        s.serialize_field("fork_turn_seq", &self.fork_turn_seq)?;
        s.serialize_field("archived", &self.archived())?;
        s.end()
    }
}

#[derive(Deserialize)]
struct ChatSpecWire {
    #[serde(default = "default_uuid_str")]
    id: String,
    #[serde(default)]
    storage_id: Option<String>,
    #[serde(default = "default_chat_name")]
    name: String,
    session_id: String,
    user_id: String,
    #[serde(default = "default_channel_name")]
    channel: String,
    #[serde(default = "Utc::now")]
    created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    updated_at: DateTime<Utc>,
    #[serde(default)]
    last_finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    meta: BTreeMap<String, Value>,
    #[serde(default = "default_status_idle")]
    status: String,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    archived_at: Option<DateTime<Utc>>,
    #[serde(default)]
    source: SessionSource,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    parent_session_id: Option<String>,
    #[serde(default)]
    root_session_id: Option<String>,
    #[serde(default)]
    parent_chat_id: Option<String>,
    #[serde(default)]
    fork_name_root_id: Option<String>,
    #[serde(default)]
    fork_turn_id: Option<String>,
    #[serde(default)]
    fork_turn_seq: Option<u64>,
}

impl<'de> Deserialize<'de> for ChatSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatSpecWire::deserialize(deserializer)?;
        let storage_id = wire.storage_id.unwrap_or_else(|| wire.id.clone());
        let mut spec = Self {
            id: wire.id,
            storage_id,
            name: wire.name,
            session_id: wire.session_id,
            user_id: wire.user_id,
            channel: wire.channel,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
            last_finished_at: wire.last_finished_at,
            meta: wire.meta,
            status: wire.status,
            pinned: wire.pinned,
            archived_at: wire.archived_at,
            source: wire.source,
            group_id: wire.group_id,
            parent_session_id: wire.parent_session_id,
            root_session_id: wire.root_session_id,
            parent_chat_id: wire.parent_chat_id,
            fork_name_root_id: wire.fork_name_root_id,
            fork_turn_id: wire.fork_turn_id,
            fork_turn_seq: wire.fork_turn_seq,
        };
        spec.validate().map_err(DeError::custom)?;
        Ok(spec)
    }
}

// ---------------------------------------------------------------------------
// Update / Request DTOs (`extra = "forbid"`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ChatUpdate {
    pub name: Option<String>,
    pub pinned: Option<bool>,
    pub group_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatUpdateWire {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    group_id: Option<String>,
}

impl<'de> Deserialize<'de> for ChatUpdate {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatUpdateWire::deserialize(deserializer)?;
        Ok(Self {
            name: wire.name.map(|n| truncate_chat_name(&n)),
            pinned: wire.pinned,
            group_id: wire.group_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatGroupCreate {
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatGroupCreateWire {
    name: String,
}

impl<'de> Deserialize<'de> for ChatGroupCreate {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatGroupCreateWire::deserialize(deserializer)?;
        let len = wire.name.chars().count();
        if !(1..=CHAT_GROUP_NAME_MAX_LENGTH).contains(&len) {
            return Err(DeError::custom(
                "ChatGroupCreate name must be between 1 and 64 characters",
            ));
        }
        Ok(Self { name: wire.name })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatGroupUpdate {
    pub name: Option<String>,
    pub pinned: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatGroupUpdateWire {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
}

impl<'de> Deserialize<'de> for ChatGroupUpdate {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatGroupUpdateWire::deserialize(deserializer)?;
        if let Some(ref name) = wire.name {
            let len = name.chars().count();
            if !(1..=CHAT_GROUP_NAME_MAX_LENGTH).contains(&len) {
                return Err(DeError::custom(
                    "ChatGroupUpdate name must be between 1 and 64 characters",
                ));
            }
        }
        if wire.name.is_none() && wire.pinned.is_none() {
            return Err(DeError::custom("At least one group field must be provided"));
        }
        Ok(Self {
            name: wire.name,
            pinned: wire.pinned,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatGroupOrderUpdate {
    pub group_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatGroupOrderUpdateWire {
    group_ids: Vec<String>,
}

impl<'de> Deserialize<'de> for ChatGroupOrderUpdate {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatGroupOrderUpdateWire::deserialize(deserializer)?;
        if wire.group_ids.len() < 2 {
            return Err(DeError::custom("group_ids must contain at least 2 items"));
        }
        Ok(Self {
            group_ids: wire.group_ids,
        })
    }
}

// ---------------------------------------------------------------------------
// History, Pagination, and Batch DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatContextState {
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub usage: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatHistoryMetadata {
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_before: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub migration_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatHistory {
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default = "default_status_idle")]
    pub status: String,
    #[serde(default)]
    pub steer_scope: Option<String>,
    #[serde(default)]
    pub steer: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub turn_fork_capabilities: BTreeMap<String, bool>,
    #[serde(default)]
    pub history: Option<ChatHistoryMetadata>,
    #[serde(default)]
    pub context_state: Option<ChatContextState>,
}

impl Default for ChatHistory {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            status: default_status_idle(),
            steer_scope: None,
            steer: None,
            turn_fork_capabilities: BTreeMap::new(),
            history: None,
            context_state: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatMessagePage {
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_before: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub migration_pending: bool,
    #[serde(default)]
    pub steer_scope: Option<String>,
    #[serde(default)]
    pub steer: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub turn_fork_capabilities: BTreeMap<String, bool>,
    #[serde(default)]
    pub messages: Vec<Message>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatUserMessage {
    pub message_id: String,
    #[serde(default)]
    pub client_message_id: Option<String>,
    pub preview: String,
    pub created_at: String,
    pub anchor: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatUserMessagePage {
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_before: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub migration_pending: bool,
    #[serde(default)]
    pub items: Vec<ChatUserMessage>,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFailure {
    pub chat_id: String,
    pub reason: BatchFailureReason,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchArchiveResult {
    #[serde(default)]
    pub succeeded: Vec<String>,
    #[serde(default)]
    pub failed: Vec<BatchFailure>,
}

// ---------------------------------------------------------------------------
// ChatsFile (`chats.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChatsFile {
    pub version: u32,
    pub chats: Vec<ChatSpec>,
    pub groups: Vec<ChatGroup>,
}

impl Default for ChatsFile {
    fn default() -> Self {
        Self {
            version: default_chats_version(),
            chats: Vec::new(),
            groups: default_chat_groups(),
        }
    }
}

impl ChatsFile {
    /// Ensure every built-in source-driven group is present in `self.groups`.
    pub fn ensure_system_groups(&mut self) {
        let existing: HashSet<String> = self.groups.iter().map(|g| g.id.clone()).collect();
        for group in default_chat_groups() {
            if !existing.contains(&group.id) {
                self.groups.push(group);
            }
        }
    }
}

#[derive(Deserialize)]
struct ChatsFileWire {
    #[serde(default = "default_chats_version")]
    version: u32,
    #[serde(default)]
    chats: Vec<ChatSpec>,
    #[serde(default = "default_chat_groups")]
    groups: Vec<ChatGroup>,
}

impl<'de> Deserialize<'de> for ChatsFile {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ChatsFileWire::deserialize(deserializer)?;
        let mut cf = Self {
            version: wire.version,
            chats: wire.chats,
            groups: wire.groups,
        };
        cf.ensure_system_groups();
        Ok(cf)
    }
}

// ---------------------------------------------------------------------------
// Transcript storage models (`src/qwenpaw/app/chats/transcript_models.py`)
// ---------------------------------------------------------------------------

/// Exclusive position before which an older transcript page is read.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct TranscriptCursor {
    pub turn_seq: i64,
    pub ordinal: i64,
    #[serde(default)]
    pub content_before: i64,
    #[serde(default)]
    pub text_before: i64,
    #[serde(default)]
    pub snapshot_turn_seq: Option<i64>,
    #[serde(default)]
    pub snapshot_event_seq: Option<i64>,
}

impl PartialEq for TranscriptCursor {
    fn eq(&self, other: &Self) -> bool {
        self.turn_seq == other.turn_seq
            && self.ordinal == other.ordinal
            && self.content_before == other.content_before
            && self.text_before == other.text_before
    }
}

/// One byte-bounded transcript page in chronological display order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptPage {
    pub messages: Vec<Message>,
    #[serde(default)]
    pub next_before: Option<TranscriptCursor>,
    pub has_more: bool,
    pub snapshot_turn_seq: i64,
    #[serde(default)]
    pub snapshot_event_seq: i64,
}

/// One lightweight user-message navigation entry backed by a [`TranscriptCursor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptUserMessage {
    pub message_id: String,
    pub preview: String,
    pub created_at: String,
    pub anchor: TranscriptCursor,
    #[serde(default)]
    pub client_message_id: Option<String>,
}

/// One stable page of user-message navigation entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptUserMessagePage {
    pub items: Vec<TranscriptUserMessage>,
    #[serde(default)]
    pub next_before: Option<TranscriptCursor>,
    pub has_more: bool,
    pub snapshot_turn_seq: i64,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub snapshot_event_seq: i64,
}

/// Persisted agent runtime state for one conversation context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub state: BTreeMap<String, Value>,
    pub context_generation: u64,
    #[serde(default)]
    pub current_usage: Option<BTreeMap<String, Value>>,
}
