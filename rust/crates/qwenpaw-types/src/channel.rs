//! Channel routing types, protocol constants, and core channel-protocol DTOs.
//!
//! Mirrors `src/qwenpaw/app/channels/schema.py`,
//! `src/qwenpaw/channel_protocol/{errors,models,release_target_registry}.py`,
//! and `src/qwenpaw/_control_state.py`.

#![forbid(unsafe_code)]

use crate::errors::{QwenPawError, Result};
use crate::identifiers::validate_channel_key;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Channel schema constants (`src/qwenpaw/app/channels/schema.py`)
// ---------------------------------------------------------------------------

/// Built-in channel type identifiers. Plugin channels may use arbitrary keys.
pub const BUILTIN_CHANNEL_TYPES: &[&str] = &[
    "imessage", "discord", "dingtalk", "feishu", "qq", "telegram", "mqtt", "console", "voice",
    "sip", "slack", "xiaoyi", "yuanbao",
];

/// Open string alias matching `ChannelType = str` in Python.
pub type ChannelType = String;

/// Default channel when none is specified.
pub const DEFAULT_CHANNEL: &str = "console";

// ---------------------------------------------------------------------------
// Channel protocol constants (`src/qwenpaw/channel_protocol/*`)
// ---------------------------------------------------------------------------

pub const RELEASE_TARGET_REGISTRY_VERSION: u32 = 1;
pub const RELEASE_TARGET_PLATFORM_TAGS: &[&str] =
    &["macosx_11_0_arm64", "manylinux_2_28_x86_64", "win_amd64"];

pub const JSONRPC_VERSION: &str = "2.0";
pub const CONTENT_SOURCE_CAPABILITY: &str = "send.content_source.v1";
pub const SEMANTIC_PARTS_CAPABILITY: &str = "send.semantic_parts.v1";
pub const STRUCTURED_PARTS_CAPABILITY: &str = "send.structured_parts.v1";
pub const RAW_COMPLETED_TEXT_CAPABILITY: &str = "send.raw_completed_text.v1";
pub const UNKNOWN_ACTOR_CAPABILITY: &str = "event.unknown_actor.v1";
pub const APPROVAL_RESOLUTION_CAPABILITY: &str = "send.approval_resolution.v1";
pub const TEXT_MERGE_CAPABILITY: &str = "channel.text_merge.v1";
pub const AUTH_QRCODE_CAPABILITY: &str = "channel.auth.qrcode.v1";
pub const RUN_EVENTS_CAPABILITY: &str = "channel.run_events.v1";
pub const MAX_METHOD_LENGTH: usize = 128;
pub const MAX_RESPONSE_HANDLE_LENGTH: usize = 512;
pub const MAX_AUTH_SCAN_URL_LENGTH: usize = 4096;

pub const RPC_LIFECYCLE_ERROR: i32 = -32010;
pub const RPC_FENCING_ERROR: i32 = -32011;
pub const RPC_AUTH_ERROR: i32 = -32012;
pub const RPC_CAPABILITY_ERROR: i32 = -32013;
pub const RPC_RESPONSE_OPEN_FAILED: i32 = -32014;

// ---------------------------------------------------------------------------
// ChannelAddress
// ---------------------------------------------------------------------------

/// Unified routing address for channel delivery (`kind` + `id` + optional `extra`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelAddress {
    pub kind: String,
    pub id: String,
    #[serde(default)]
    pub extra: Option<BTreeMap<String, Value>>,
}

impl ChannelAddress {
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            extra: None,
        }
    }

    pub fn with_extra(
        kind: impl Into<String>,
        id: impl Into<String>,
        extra: BTreeMap<String, Value>,
    ) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
            extra: Some(extra),
        }
    }

    /// Return the string handle (`extra["to_handle"]` if present, else `"{kind}:{id}"`).
    pub fn to_handle(&self) -> String {
        if let Some(extra) = &self.extra {
            if let Some(val) = extra.get("to_handle") {
                return match val {
                    Value::String(s) => s.clone(),
                    Value::Null => "None".to_string(),
                    Value::Bool(true) => "True".to_string(),
                    Value::Bool(false) => "False".to_string(),
                    other => other.to_string(),
                };
            }
        }
        format!("{}:{}", self.kind, self.id)
    }
}

// ---------------------------------------------------------------------------
// Core channel protocol DTOs
// ---------------------------------------------------------------------------

/// Common instance and generation identity for channel control RPC methods.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IdentityParams {
    pub channel_key: String,
    pub instance_id: String,
    pub generation: u64,
}

impl IdentityParams {
    pub fn validate(&self) -> Result<()> {
        validate_channel_key(&self.channel_key)?;
        if self.instance_id.is_empty() {
            return Err(QwenPawError::Validation(
                "instance_id must be a non-empty string".to_string(),
            ));
        }
        if self.generation < 1 {
            return Err(QwenPawError::Validation(
                "generation must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Stable conversation identity carried inside an [`InboundEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRef {
    pub id: String,
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default)]
    pub thread_id: Option<String>,
}

/// Stable platform-independent inbound event submitted by a channel runner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboundEvent {
    pub event_id: String,
    pub channel_key: String,
    pub instance_id: String,
    pub generation: u64,
    pub conversation: ConversationRef,
    pub sender_id: String,
    pub acl_sender_id: String,
    pub sender_name: String,
    pub content_parts: Vec<Value>,
    pub event_kind: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_handle: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub actor_unknown: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Per-event rejection returned in a reliable batch ACK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedEvent {
    pub event_id: String,
    pub reason_code: String,
    pub retryable: bool,
}

/// Per-event ACK returned after Core persistence and deduplication.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBatchAck {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub accepted_event_ids: Vec<String>,
    #[serde(default)]
    pub duplicate_event_ids: Vec<String>,
    #[serde(default)]
    pub rejected_events: Vec<RejectedEvent>,
}

/// Host-created control request binding (`src/qwenpaw/_control_state.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRequestBinding {
    pub command_request_id: String,
    pub channel_key: String,
    pub instance_id: String,
    pub generation: u64,
    pub response_handle: String,
    pub session_id: String,
    pub root_session_id: String,
    pub user_id: String,
    pub agent_id: String,
    pub source_request_id: String,
}

impl ControlRequestBinding {
    pub const MAX_ENCODED_BYTES: usize = 16_384;

    pub fn validate(&self) -> Result<()> {
        if self.generation < 1
            || self.command_request_id.is_empty()
            || self.channel_key.is_empty()
            || self.instance_id.is_empty()
            || self.response_handle.is_empty()
            || self.session_id.is_empty()
            || self.root_session_id.is_empty()
            || self.user_id.is_empty()
            || self.agent_id.is_empty()
        {
            return Err(QwenPawError::Validation(
                "CONTROL_BINDING_INVALID".to_string(),
            ));
        }
        let encoded = serde_json::to_vec(self)?;
        if encoded.len() > Self::MAX_ENCODED_BYTES {
            return Err(QwenPawError::Validation(
                "CONTROL_BINDING_TOO_LARGE".to_string(),
            ));
        }
        Ok(())
    }
}
