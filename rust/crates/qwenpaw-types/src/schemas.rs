//! Streaming envelope schemas mirroring `src/qwenpaw/schemas.py`.
//!
//! All enums serialize in `snake_case`, and all envelope structs preserve
//! unknown fields via `#[serde(flatten)] pub extra: BTreeMap<String, Value>`
//! (`ConfigDict(extra="allow")`).

#![forbid(unsafe_code)]

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
    System,
    Tool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    #[default]
    Message,
    Reasoning,
    PluginCall,
    PluginCallOutput,
    FunctionCall,
    FunctionCallOutput,
    McpToolCall,
    McpToolCallOutput,
    Progress,
    Result,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Created,
    InProgress,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentType {
    Text,
    Image,
    Audio,
    Video,
    Data,
    File,
    Refusal,
}

// ---------------------------------------------------------------------------
// Default helpers
// ---------------------------------------------------------------------------

fn default_content_object() -> String {
    "content".to_string()
}

fn default_text_type() -> ContentType {
    ContentType::Text
}

fn default_image_type() -> ContentType {
    ContentType::Image
}

fn default_audio_type() -> ContentType {
    ContentType::Audio
}

fn default_video_type() -> ContentType {
    ContentType::Video
}

fn default_file_type() -> ContentType {
    ContentType::File
}

fn default_data_type() -> ContentType {
    ContentType::Data
}

fn default_refusal_type() -> ContentType {
    ContentType::Refusal
}

fn default_message_id() -> String {
    Uuid::new_v4().simple().to_string()
}

fn default_in_progress() -> RunStatus {
    RunStatus::InProgress
}

fn default_completed() -> RunStatus {
    RunStatus::Completed
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Content blocks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextContent {
    #[serde(rename = "type", default = "default_text_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub text: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for TextContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Text,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            text: String::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl TextContent {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageContent {
    #[serde(rename = "type", default = "default_image_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for ImageContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Image,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            image_url: None,
            extra: BTreeMap::new(),
        }
    }
}

impl ImageContent {
    pub fn new(image_url: impl Into<String>) -> Self {
        Self {
            image_url: Some(image_url.into()),
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioContent {
    #[serde(rename = "type", default = "default_audio_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for AudioContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Audio,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            data: None,
            format: None,
            extra: BTreeMap::new(),
        }
    }
}

impl AudioContent {
    pub fn new(data: Option<String>, format: Option<String>) -> Self {
        Self {
            data,
            format,
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoContent {
    #[serde(rename = "type", default = "default_video_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub video_url: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for VideoContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Video,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            video_url: None,
            extra: BTreeMap::new(),
        }
    }
}

impl VideoContent {
    pub fn new(video_url: impl Into<String>) -> Self {
        Self {
            video_url: Some(video_url.into()),
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileContent {
    #[serde(rename = "type", default = "default_file_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub file_url: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for FileContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::File,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            filename: None,
            file_url: None,
            extra: BTreeMap::new(),
        }
    }
}

impl FileContent {
    pub fn new(filename: Option<String>, file_url: Option<String>) -> Self {
        Self {
            filename,
            file_url,
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataContent {
    #[serde(rename = "type", default = "default_data_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub data: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for DataContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Data,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            data: Value::Null,
            extra: BTreeMap::new(),
        }
    }
}

impl DataContent {
    pub fn new(data: Value) -> Self {
        Self {
            data,
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefusalContent {
    #[serde(rename = "type", default = "default_refusal_type")]
    pub r#type: ContentType,
    #[serde(default)]
    pub delta: bool,
    #[serde(default)]
    pub index: Option<i64>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default = "default_content_object")]
    pub object: String,
    #[serde(default)]
    pub msg_id: Option<String>,
    #[serde(default)]
    pub refusal: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for RefusalContent {
    fn default() -> Self {
        Self {
            r#type: ContentType::Refusal,
            delta: false,
            index: None,
            status: None,
            object: default_content_object(),
            msg_id: None,
            refusal: String::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl RefusalContent {
    pub fn new(refusal: impl Into<String>) -> Self {
        Self {
            refusal: refusal.into(),
            ..Self::default()
        }
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = Some(RunStatus::InProgress);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = Some(RunStatus::Completed);
        self
    }
}

/// Polymorphic content block mirroring `Content` + `_coerce_content_item`.
///
/// Known `"type"` tags deserialize into their typed `*Content` struct;
/// unrecognized tags or non-coercible values are preserved verbatim in
/// [`ContentBlock::Unknown`].
#[derive(Debug, Clone, PartialEq)]
pub enum ContentBlock {
    Text(TextContent),
    Image(ImageContent),
    Audio(AudioContent),
    Video(VideoContent),
    File(FileContent),
    Data(DataContent),
    Refusal(RefusalContent),
    Unknown(Value),
}

impl ContentBlock {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text(TextContent::new(text))
    }

    pub fn image(image_url: impl Into<String>) -> Self {
        Self::Image(ImageContent::new(image_url))
    }

    pub fn audio(data: Option<String>, format: Option<String>) -> Self {
        Self::Audio(AudioContent::new(data, format))
    }

    pub fn video(video_url: impl Into<String>) -> Self {
        Self::Video(VideoContent::new(video_url))
    }

    pub fn file(filename: Option<String>, file_url: Option<String>) -> Self {
        Self::File(FileContent::new(filename, file_url))
    }

    pub fn data(data: Value) -> Self {
        Self::Data(DataContent::new(data))
    }

    pub fn refusal(refusal: impl Into<String>) -> Self {
        Self::Refusal(RefusalContent::new(refusal))
    }

    pub fn content_type(&self) -> Option<ContentType> {
        match self {
            Self::Text(_) => Some(ContentType::Text),
            Self::Image(_) => Some(ContentType::Image),
            Self::Audio(_) => Some(ContentType::Audio),
            Self::Video(_) => Some(ContentType::Video),
            Self::File(_) => Some(ContentType::File),
            Self::Data(_) => Some(ContentType::Data),
            Self::Refusal(_) => Some(ContentType::Refusal),
            Self::Unknown(_) => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t.text.as_str()),
            _ => None,
        }
    }
}

impl Serialize for ContentBlock {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Text(v) => v.serialize(serializer),
            Self::Image(v) => v.serialize(serializer),
            Self::Audio(v) => v.serialize(serializer),
            Self::Video(v) => v.serialize(serializer),
            Self::File(v) => v.serialize(serializer),
            Self::Data(v) => v.serialize(serializer),
            Self::Refusal(v) => v.serialize(serializer),
            Self::Unknown(v) => v.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ContentBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let Some(tag) = value
            .as_object()
            .and_then(|obj| obj.get("type"))
            .and_then(Value::as_str)
        else {
            return Ok(Self::Unknown(value));
        };

        let coerced = match tag {
            "text" => serde_json::from_value::<TextContent>(value.clone()).map(Self::Text),
            "image" => serde_json::from_value::<ImageContent>(value.clone()).map(Self::Image),
            "audio" => serde_json::from_value::<AudioContent>(value.clone()).map(Self::Audio),
            "video" => serde_json::from_value::<VideoContent>(value.clone()).map(Self::Video),
            "file" => serde_json::from_value::<FileContent>(value.clone()).map(Self::File),
            "data" => serde_json::from_value::<DataContent>(value.clone()).map(Self::Data),
            "refusal" => serde_json::from_value::<RefusalContent>(value.clone()).map(Self::Refusal),
            _ => return Ok(Self::Unknown(value)),
        };

        Ok(coerced.unwrap_or(Self::Unknown(value)))
    }
}

// ---------------------------------------------------------------------------
// Function / tool call payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FunctionCall {
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub arguments: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FunctionCallOutput {
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

// ---------------------------------------------------------------------------
// Message, Event, AgentRequest, AgentResponse
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    #[serde(default = "default_message_id")]
    pub id: String,
    #[serde(rename = "type", default)]
    pub r#type: MessageType,
    #[serde(default)]
    pub role: Option<Role>,
    #[serde(default)]
    pub content: Vec<ContentBlock>,
    #[serde(default = "default_in_progress")]
    pub status: RunStatus,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for Message {
    fn default() -> Self {
        Self {
            id: default_message_id(),
            r#type: MessageType::Message,
            role: None,
            content: Vec::new(),
            status: RunStatus::InProgress,
            metadata: None,
            extra: BTreeMap::new(),
        }
    }
}

impl Message {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: Some(Role::User),
            content: vec![ContentBlock::text(text)],
            ..Self::default()
        }
    }

    pub fn assistant(text: impl Into<String>) -> Self {
        Self {
            role: Some(Role::Assistant),
            content: vec![ContentBlock::text(text)],
            ..Self::default()
        }
    }

    pub fn system(text: impl Into<String>) -> Self {
        Self {
            role: Some(Role::System),
            content: vec![ContentBlock::text(text)],
            ..Self::default()
        }
    }

    pub fn add_content(&mut self, new_content: ContentBlock) -> &mut Self {
        self.content.push(new_content);
        self
    }

    pub fn completed(&mut self) -> &mut Self {
        self.status = RunStatus::Completed;
        self
    }

    pub fn in_progress(&mut self) -> &mut Self {
        self.status = RunStatus::InProgress;
        self
    }

    /// Concatenate all text content blocks in this message.
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        for block in &self.content {
            if let Some(t) = block.as_text() {
                out.push_str(t);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub object: Option<String>,
    #[serde(default)]
    pub status: Option<RunStatus>,
    #[serde(default)]
    pub data: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

const STRIPPED_REQUEST_KEYS: &[&str] = &["_channel_control_state", "_channel_actor_unknown"];

#[derive(Deserialize)]
struct AgentRequestWire {
    #[serde(default)]
    input: Vec<Message>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default = "default_true")]
    stream: bool,
    #[serde(default)]
    metadata: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Incoming agent request envelope.
///
/// Mirrors `AgentRequest` in `src/qwenpaw/schemas.py`, stripping private
/// control provenance keys (`_channel_control_state`, `_channel_actor_unknown`)
/// on deserialization.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentRequest {
    #[serde(default)]
    pub input: Vec<Message>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default = "default_true")]
    pub stream: bool,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for AgentRequest {
    fn default() -> Self {
        Self {
            input: Vec::new(),
            session_id: None,
            user_id: None,
            stream: true,
            metadata: None,
            extra: BTreeMap::new(),
        }
    }
}

impl AgentRequest {
    /// Remove reserved host-only control provenance keys from `extra`.
    pub fn strip_control_provenance(&mut self) {
        for key in STRIPPED_REQUEST_KEYS {
            self.extra.remove(*key);
        }
    }
}

impl<'de> Deserialize<'de> for AgentRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut wire = AgentRequestWire::deserialize(deserializer)?;
        for key in STRIPPED_REQUEST_KEYS {
            wire.extra.remove(*key);
        }
        Ok(Self {
            input: wire.input,
            session_id: wire.session_id,
            user_id: wire.user_id,
            stream: wire.stream,
            metadata: wire.metadata,
            extra: wire.extra,
        })
    }
}

/// Top-level agent response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentResponse {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub output: Vec<Message>,
    #[serde(default = "default_completed")]
    pub status: RunStatus,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub metadata: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for AgentResponse {
    fn default() -> Self {
        Self {
            id: None,
            output: Vec::new(),
            status: RunStatus::Completed,
            created_at: None,
            completed_at: None,
            metadata: None,
            extra: BTreeMap::new(),
        }
    }
}

/// Parse a `ContentBlock` from a JSON value (best-effort coercion).
pub fn coerce_content_item(value: Value) -> Result<ContentBlock, serde_json::Error> {
    ContentBlock::deserialize(value).map_err(DeError::custom)
}
