//! Chat management service (`ChatService`, `ChatResolution`, `thinking_view`,
//! `AutoTitleGenerator`, steer/history pagination, project-dir bindings, and
//! transcript forking).
//!
//! Mirrors `src/qwenpaw/app/chats/{manager,resolver,title_generator,api}.py`
//! and `src/qwenpaw/services/session_thinking.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use qwenpaw_config::{AgentProfileConfig, AutoTitleConfig, Config, ModelSlotConfig};
use qwenpaw_providers::{
    resolve_context_window, ChatModel, ChatRequest, ModelInfo, ModelThinkingControl, ProviderInfo,
    ProviderManager, ThinkingControl, ThinkingLevel,
};
use qwenpaw_storage::{
    ChatRepository, ConversationEventStore, JsonChatRepository, NewEvent, SteerEntry, SteerStatus,
    SteerStore, TokenUsageManager, TranscriptStore, TurnStatus,
};
use qwenpaw_types::{
    normalize_resolved_path, truncate_chat_name, BatchArchiveResult, BatchFailure,
    BatchFailureReason, ChatContextState, ChatGroup, ChatGroupKind, ChatGroupUpdate, ChatHistory,
    ChatHistoryMetadata, ChatMessagePage, ChatSpec, ChatUpdate, ChatUserMessage,
    ChatUserMessagePage, Message, QwenPawError, Result, Role, SessionSource, TranscriptCursor,
    DEFAULT_CHANNEL,
};
use regex::Regex;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::types::{config_slot_to_provider, default_model_thinking_control, ThinkingView};

/// Maximum batch size for archive / unarchive / delete endpoints (`MAX_BATCH_SIZE`).
pub const MAX_BATCH_SIZE: usize = 500;
/// Maximum number of bound project directories per chat (`MAX_PROJECT_DIRS`).
pub const MAX_PROJECT_DIRS: usize = 10;
/// Maximum length of a project directory label (`MAX_PROJECT_DIR_LABEL_LENGTH`).
pub const MAX_PROJECT_DIR_LABEL_LENGTH: usize = 50;
/// Maximum length of a chat group name (`CHAT_GROUP_NAME_MAX_LENGTH`).
pub const CHAT_GROUP_NAME_MAX_LENGTH: usize = 64;

/// Default page byte limit (2 MiB) for `/api/chats/{chat_id}/messages`.
pub const DEFAULT_MESSAGE_PAGE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Minimum allowed page byte limit for `/api/chats/{chat_id}/messages`.
pub const MIN_MESSAGE_PAGE_MAX_BYTES: usize = 2048;
/// Reserve left for the page envelope JSON overhead when slicing pages.
const PAGE_ENVELOPE_RESERVE_BYTES: usize = 1024;

/// Maximum input characters forwarded to the LLM for auto-title generation.
pub const MAX_TITLE_INPUT_CHARS: usize = 500;
/// Prefix identifying proactive helper messages that receive a fixed title.
pub const PROACTIVE_MESSAGE_PREFIX: &str = "[Agent proactive_helper requesting]";
/// Fixed chat title assigned to proactive helper conversations.
pub const PROACTIVE_CHAT_TITLE: &str = "[Proactive信息]";
/// System prompt instructing the LLM to generate a concise chat title.
pub const TITLE_PROMPT: &str = "You generate short titles for chat sessions. Given the first user message, reply with a concise title (at most 6 words, no quotes, no trailing punctuation, same language as the message) that captures the topic. Reply with the title only.";

/// An agent and the persisted [`ChatSpec`] identity that it owns (`resolver.py`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResolution {
    pub agent_id: String,
    pub chat: ChatSpec,
}

/// Incoming project directory binding entry (`PUT /api/chats/{chat_id}/project-dirs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDirInput {
    pub path: String,
    #[serde(default)]
    pub label: Option<String>,
}

/// Resolved project directory entry returned to UI clients (`ProjectDirEntryView`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDirBinding {
    pub path: String,
    pub label: Option<String>,
    pub exists: bool,
    pub nested_with: Option<String>,
    pub is_workspace: bool,
}

/// Effective project-directory list and provenance for a chat (`ProjectDirsResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDirsView {
    pub project_dirs: Vec<ProjectDirBinding>,
    pub source: String,
    pub agent_project_dir: Option<String>,
}

/// Steer status and receipts for a chat (`GET /api/chats/{chat_id}/steer`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatSteerState {
    pub scope: String,
    pub turn_id: Option<String>,
    pub needs_sync: bool,
    pub can_steer: bool,
    pub reason: Option<String>,
    pub receipts: Vec<SteerEntry>,
}

/// Fork capability status for a chat turn (`GET /api/chats/{chat_id}/fork-capability`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkCapabilityView {
    pub can_fork: bool,
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Chat Ownership & Cross-Agent Resolution (`resolver.py`)
// ---------------------------------------------------------------------------

/// Return `true` when a chat belongs to a PawApp dialogue surface (`meta["pawapp"]["app_id"]`).
pub fn is_app_owned_chat(chat: &ChatSpec) -> bool {
    let Some(owner) = chat.meta.get("pawapp").and_then(Value::as_object) else {
        return false;
    };
    match owner.get("app_id") {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(_)) => true,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        _ => false,
    }
}

fn available_in_console(workspace_dir: &Path) -> bool {
    let path = workspace_dir.join("agent.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return true;
    };
    let template_id = val.get("template_id").and_then(Value::as_str).unwrap_or("");
    !template_id.starts_with("pawapp:")
}

/// Find matching non-app-owned chats across all enabled agent workspaces in `config`.
///
/// Exact `chat.id == reference_id` matches take precedence over `session_id == reference_id`
/// aliases scoped to `current_agent_id`.
pub async fn find_chat_matches(
    config: &Config,
    reference_id: &str,
    current_agent_id: Option<&str>,
) -> Result<Vec<ChatResolution>> {
    let mut exact_matches = Vec::new();
    let mut alias_matches = Vec::new();

    for (agent_id, profile) in &config.agents.profiles {
        if !profile.enabled {
            continue;
        }
        let ws = PathBuf::from(&profile.workspace_dir);
        if !available_in_console(&ws) {
            continue;
        }
        let repo = JsonChatRepository::new(ws.join("chats.json"));
        let catalog = repo.load().await?;
        for chat in catalog.chats {
            if is_app_owned_chat(&chat) {
                continue;
            }
            if chat.id == reference_id {
                exact_matches.push(ChatResolution {
                    agent_id: agent_id.clone(),
                    chat,
                });
            } else if current_agent_id == Some(agent_id.as_str()) && chat.session_id == reference_id
            {
                alias_matches.push(ChatResolution {
                    agent_id: agent_id.clone(),
                    chat,
                });
            }
        }
    }

    if exact_matches.is_empty() {
        Ok(alias_matches)
    } else {
        Ok(exact_matches)
    }
}

/// Resolve a single unambiguous [`ChatResolution`] across `config.agents.profiles`.
pub async fn resolve_chat_in_config(
    config: &Config,
    reference_id: &str,
    current_agent_id: Option<&str>,
) -> Result<ChatResolution> {
    let mut matches = find_chat_matches(config, reference_id, current_agent_id).await?;
    if matches.is_empty() {
        return Err(QwenPawError::NotFound(format!(
            "Chat not found: {reference_id}"
        )));
    }
    if matches.len() != 1 {
        return Err(QwenPawError::Validation(format!(
            "Chat reference is ambiguous: {reference_id}"
        )));
    }
    Ok(matches.remove(0))
}

// ---------------------------------------------------------------------------
// Thinking View & Resolution (`services/session_thinking.py` & `providers/thinking.py`)
// ---------------------------------------------------------------------------

/// Read the session-scoped model override stored in `chat.meta["runtime_context"]["model"]`.
pub fn session_model_from_meta(meta: &BTreeMap<String, Value>) -> Option<ModelSlotConfig> {
    let raw = meta
        .get("runtime_context")
        .and_then(Value::as_object)
        .and_then(|rt| rt.get("model"))?;
    let slot: ModelSlotConfig = serde_json::from_value(raw.clone()).ok()?;
    if slot.provider_id.trim().is_empty() || slot.model.trim().is_empty() {
        None
    } else {
        Some(slot)
    }
}

/// Read the per-model thinking preference stored in `chat.meta["runtime_context"]["thinking"][model_key]`.
pub fn session_thinking_from_meta(
    meta: &BTreeMap<String, Value>,
    model_key: &str,
) -> Option<ThinkingControl> {
    let raw = meta
        .get("runtime_context")
        .and_then(Value::as_object)
        .and_then(|rt| rt.get("thinking"))
        .and_then(Value::as_object)
        .and_then(|t| t.get(model_key))?;
    serde_json::from_value::<ThinkingControl>(raw.clone()).ok()
}

fn config_thinking_to_provider(level: qwenpaw_config::ThinkingLevel) -> ThinkingLevel {
    match level {
        qwenpaw_config::ThinkingLevel::Inherit => ThinkingLevel::Inherit,
        qwenpaw_config::ThinkingLevel::Off => ThinkingLevel::Off,
        qwenpaw_config::ThinkingLevel::Minimal => ThinkingLevel::Minimal,
        qwenpaw_config::ThinkingLevel::Low => ThinkingLevel::Low,
        qwenpaw_config::ThinkingLevel::Medium => ThinkingLevel::Medium,
        qwenpaw_config::ThinkingLevel::High => ThinkingLevel::High,
        qwenpaw_config::ThinkingLevel::Xhigh => ThinkingLevel::Xhigh,
        qwenpaw_config::ThinkingLevel::Max => ThinkingLevel::Max,
        qwenpaw_config::ThinkingLevel::Budget => ThinkingLevel::Budget,
    }
}

fn effort_str_to_level(raw: &str) -> Option<ThinkingLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "minimal" => Some(ThinkingLevel::Minimal),
        "low" => Some(ThinkingLevel::Low),
        "medium" => Some(ThinkingLevel::Medium),
        "high" => Some(ThinkingLevel::High),
        "xhigh" => Some(ThinkingLevel::Xhigh),
        "max" => Some(ThinkingLevel::Max),
        "off" | "none" => Some(ThinkingLevel::Off),
        _ => None,
    }
}

/// Resolve a requested [`ThinkingControl`] against the serving model's [`ModelThinkingControl`],
/// returning `(effective_control, optional_adaptation_reason)`.
pub fn resolve_thinking_preference(
    requested: &ThinkingControl,
    control: &ModelThinkingControl,
) -> (ThinkingControl, Option<String>) {
    if requested.level == ThinkingLevel::Inherit {
        return (ThinkingControl::default(), None);
    }
    if matches!(control.kind.as_str(), "unknown" | "unsupported") {
        return (ThinkingControl::default(), Some(control.kind.clone()));
    }
    if requested.level == ThinkingLevel::Off {
        if control.supports_off {
            return (requested.clone(), None);
        }
        return (
            ThinkingControl::default(),
            Some("cannot_disable".to_string()),
        );
    }
    if control.kind == "budget" {
        if let (Some(low), Some(high)) = (control.budget_min, control.budget_max) {
            let ratio = match requested.level {
                ThinkingLevel::Minimal => 0.0,
                ThinkingLevel::Low => 0.15,
                ThinkingLevel::Medium => 0.4,
                ThinkingLevel::High => 0.75,
                ThinkingLevel::Xhigh | ThinkingLevel::Max => 1.0,
                ThinkingLevel::Inherit | ThinkingLevel::Off | ThinkingLevel::Budget => 0.0,
            };
            let raw_budget = requested.budget_tokens.unwrap_or_else(|| {
                (f64::from(low) + f64::from(high.saturating_sub(low)) * ratio).round() as u32
            });
            let clamped = raw_budget.clamp(low, high);
            let reason = if Some(clamped) != requested.budget_tokens {
                Some("adapted".to_string())
            } else {
                None
            };
            return (
                ThinkingControl {
                    level: ThinkingLevel::Budget,
                    budget_tokens: Some(clamped),
                },
                reason,
            );
        }
        return (ThinkingControl::default(), Some("adapted".to_string()));
    }

    if requested.level == ThinkingLevel::Budget {
        return (
            ThinkingControl::default(),
            Some("incompatible_control".to_string()),
        );
    }
    if let Some(effort_str) = requested.level.as_effort_str() {
        if control.efforts.iter().any(|e| e == effort_str) {
            return (requested.clone(), None);
        }
    }

    const EFFORT_ORDER: &[&str] = &["minimal", "low", "medium", "high", "xhigh", "max"];
    let target_idx = requested
        .level
        .as_effort_str()
        .and_then(|s| EFFORT_ORDER.iter().position(|&e| e == s))
        .unwrap_or(2);
    let chosen = control
        .efforts
        .iter()
        .filter(|e| EFFORT_ORDER.contains(&e.as_str()))
        .min_by_key(|e| {
            let idx = EFFORT_ORDER
                .iter()
                .position(|&x| x == e.as_str())
                .unwrap_or(0);
            idx.abs_diff(target_idx)
        })
        .or_else(|| control.efforts.first())
        .and_then(|e| effort_str_to_level(e))
        .unwrap_or(ThinkingLevel::Inherit);
    (
        ThinkingControl {
            level: chosen,
            budget_tokens: None,
        },
        Some("adapted".to_string()),
    )
}

fn extract_model_default_thinking(
    provider: &ProviderInfo,
    card: &ModelInfo,
    control: &ModelThinkingControl,
) -> Option<ThinkingControl> {
    let mut merged = provider.generate_kwargs.clone();
    for (k, v) in &card.generate_kwargs {
        merged.insert(k.clone(), v.clone());
    }
    for nested_key in ["extra_body", "chat_template_kwargs"] {
        if let Some(Value::Object(map)) = merged.get(nested_key).cloned() {
            for (k, v) in map {
                merged.insert(k, v);
            }
        }
    }
    let thinking_obj = merged.get("thinking").and_then(Value::as_object);
    let reasoning_obj = merged.get("reasoning").and_then(Value::as_object);
    let config_obj = merged.get("thinking_config").and_then(Value::as_object);
    let output_obj = merged.get("output_config").and_then(Value::as_object);

    let mut enabled = merged
        .get("enable_thinking")
        .or_else(|| merged.get("thinking_enable"))
        .and_then(Value::as_bool);
    if merged.get("disable_thinking").and_then(Value::as_bool) == Some(true) {
        enabled = Some(false);
    }

    let effort = merged
        .get("reasoning_effort")
        .or_else(|| reasoning_obj.and_then(|m| m.get("effort")))
        .or_else(|| output_obj.and_then(|m| m.get("effort")))
        .or_else(|| config_obj.and_then(|m| m.get("thinking_level")))
        .and_then(Value::as_str);

    let budget = merged
        .get("thinking_budget")
        .or_else(|| thinking_obj.and_then(|m| m.get("budget_tokens")))
        .or_else(|| config_obj.and_then(|m| m.get("thinking_budget")))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    if enabled == Some(false)
        || thinking_obj
            .and_then(|m| m.get("type"))
            .and_then(Value::as_str)
            == Some("disabled")
        || reasoning_obj
            .and_then(|m| m.get("enabled"))
            .and_then(Value::as_bool)
            == Some(false)
        || matches!(effort, Some("none" | "off"))
        || budget == Some(0)
    {
        return Some(ThinkingControl {
            level: ThinkingLevel::Off,
            budget_tokens: None,
        });
    }

    if budget.is_none() {
        if let Some(eff_str) = effort {
            if let Some(level) = effort_str_to_level(eff_str) {
                if control.kind == "effort" && control.efforts.iter().any(|e| e == eff_str) {
                    return Some(ThinkingControl {
                        level,
                        budget_tokens: None,
                    });
                }
            }
            return Some(ThinkingControl::default());
        }
    }

    if control.kind == "budget" {
        let effective_budget = budget.or(control.budget_default);
        if let (Some(b), Some(min_b), Some(max_b)) =
            (effective_budget, control.budget_min, control.budget_max)
        {
            if b >= min_b && b <= max_b {
                return Some(ThinkingControl {
                    level: ThinkingLevel::Budget,
                    budget_tokens: Some(b),
                });
            }
        }
    }

    None
}

fn is_decision_model_configured(
    agent_config: &AgentProfileConfig,
    provider_mgr: &ProviderManager,
) -> bool {
    if agent_config.backend != "qwenpaw" {
        return false;
    }
    let active = provider_mgr.active_models();
    let slot = agent_config
        .decision_model
        .as_ref()
        .map(config_slot_to_provider)
        .or_else(|| {
            active
                .default_models
                .get("decision")
                .and_then(|v| v.clone())
        });
    let Some(slot) = slot else {
        return false;
    };
    if !slot.is_configured() {
        return false;
    }
    let Some(provider) = provider_mgr.get_provider_with_secret(&slot.provider_id) else {
        return false;
    };
    if !provider.enabled {
        return false;
    }
    if provider.require_api_key && provider.api_key.trim().is_empty() {
        return false;
    }
    provider.find_model(&slot.model).is_some()
}

/// Compute the 12-field [`ThinkingView`] for an agent/session configuration
/// matching `GET /api/chats/thinking-default` (`39-chats-thinking-default`)
/// and `GET/PUT /api/chats/{chat_id}/thinking`.
pub fn thinking_view(
    agent_config: &AgentProfileConfig,
    provider_mgr: &ProviderManager,
    override_pref: Option<&ThinkingControl>,
    model_override: Option<&ModelSlotConfig>,
    meta: Option<&BTreeMap<String, Value>>,
) -> ThinkingView {
    let active_models = provider_mgr.active_models();
    let configured_override =
        model_override.filter(|s| !s.provider_id.trim().is_empty() && !s.model.trim().is_empty());

    let model_source = if configured_override.is_some() {
        "session".to_string()
    } else if agent_config
        .active_model
        .as_ref()
        .is_some_and(|s| !s.provider_id.trim().is_empty() && !s.model.trim().is_empty())
    {
        "agent".to_string()
    } else {
        "global".to_string()
    };

    let agent_default_slot = agent_config
        .active_model
        .as_ref()
        .filter(|s| !s.provider_id.trim().is_empty() && !s.model.trim().is_empty())
        .map(config_slot_to_provider)
        .or_else(|| active_models.active_llm.clone());

    let selected_slot = configured_override
        .map(config_slot_to_provider)
        .or_else(|| agent_default_slot.clone());

    let same_as_agent_default = match (&configured_override, &agent_default_slot) {
        (Some(ov), Some(def)) => ov.provider_id == def.provider_id && ov.model == def.model,
        (None, _) => true,
        _ => false,
    };

    let inherited = if same_as_agent_default {
        ThinkingControl {
            level: config_thinking_to_provider(agent_config.thinking_level),
            budget_tokens: agent_config.thinking_budget,
        }
    } else {
        ThinkingControl::default()
    };

    let mut out_provider_id: Option<String> = None;
    let mut out_model: Option<String> = None;
    let mut out_model_name: Option<String> = None;
    let mut out_ctx_len: Option<u32> = None;
    let mut out_control = default_model_thinking_control();
    let mut model_default: Option<ThinkingControl> = None;

    if agent_config.backend == "qwenpaw" {
        if let Some(slot) = selected_slot.filter(|s| s.is_configured()) {
            if let Some(provider) = provider_mgr.get_provider(&slot.provider_id) {
                if provider.enabled {
                    if let Some(card) = provider.find_model(&slot.model) {
                        if card.model_type != "decision" {
                            out_provider_id = Some(slot.provider_id.clone());
                            out_model = Some(slot.model.clone());
                            out_model_name = Some(card.name.clone());
                            out_ctx_len = Some(resolve_context_window(
                                &card.id,
                                card.max_input_length,
                                card.max_input_length_configured,
                                !provider.is_local,
                                card.max_input_length_auto_detected,
                            ));
                            out_control = card
                                .thinking_control
                                .clone()
                                .unwrap_or_else(default_model_thinking_control);
                            if inherited.level == ThinkingLevel::Inherit {
                                model_default =
                                    extract_model_default_thinking(&provider, card, &out_control);
                            }
                        }
                    }
                }
            }
        }
    }

    let model_key = match (&out_provider_id, &out_model) {
        (Some(pid), Some(mid)) => format!("{pid}:{mid}"),
        _ => String::new(),
    };

    let session_pref = if override_pref.is_some() {
        override_pref.cloned()
    } else if let Some(m) = meta {
        session_thinking_from_meta(m, &model_key)
    } else {
        None
    };

    let requested = match &session_pref {
        Some(pref) if pref.level != ThinkingLevel::Inherit => pref,
        _ => &inherited,
    };

    let (mut effective, reason) = resolve_thinking_preference(requested, &out_control);
    if effective.level == ThinkingLevel::Inherit {
        if let Some(md) = model_default {
            effective = md;
        }
    }

    let source = if session_pref
        .as_ref()
        .is_some_and(|p| p.level != ThinkingLevel::Inherit)
    {
        "session".to_string()
    } else if inherited.level != ThinkingLevel::Inherit {
        "agent".to_string()
    } else {
        "model".to_string()
    };

    ThinkingView {
        decision_model_configured: is_decision_model_configured(agent_config, provider_mgr),
        model_source,
        model: out_model,
        model_name: out_model_name,
        provider_id: out_provider_id,
        model_key,
        effective_max_input_length: out_ctx_len,
        control: out_control,
        value: session_pref.unwrap_or_default(),
        effective,
        source,
        reason,
    }
}

// ---------------------------------------------------------------------------
// AutoTitleGenerator (`app/chats/title_generator.py`)
// ---------------------------------------------------------------------------

fn leading_reasoning_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)\A\s*<(?:think(?:ing)?|analysis|reasoning)\b[^>]*>")
            .expect("valid open reasoning tag regex")
    })
}

fn strip_paired_leading_reasoning(input: &str) -> &str {
    // Strip leading `<tag ...>...</tag>` where opening and closing tag names match
    // (case-insensitive), matching Python backreference `(?P<tag>...)...</(?P=tag)>`.
    let mut current = input.trim_start();
    while let Some(caps) = leading_reasoning_tag_re().captures(current) {
        let full_open = caps.get(0).map(|m| m.end()).unwrap_or(0);
        let open_text = &current[..full_open];
        let lower_open = open_text.to_ascii_lowercase();
        let tag = ["thinking", "think", "analysis", "reasoning"]
            .iter()
            .copied()
            .find(|t| {
                lower_open
                    .trim_start()
                    .strip_prefix('<')
                    .is_some_and(|rest| rest.starts_with(t))
            });
        let Some(tag_name) = tag else {
            break;
        };
        let rest = &current[full_open..];
        let close_pattern = format!("</{tag_name}");
        let lower_rest = rest.to_ascii_lowercase();
        let Some(close_pos) = lower_rest.find(&close_pattern) else {
            break;
        };
        let after_tag_prefix = &rest[close_pos + close_pattern.len()..];
        let Some(gt_offset) = after_tag_prefix.find('>') else {
            break;
        };
        let after_close = full_open + close_pos + close_pattern.len() + gt_offset + 1;
        current = current[after_close..].trim_start();
    }
    current
}

/// Normalize raw LLM output into a single-line chat title (`title_generator.py::_clean_title`).
pub fn clean_generated_title(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = strip_paired_leading_reasoning(trimmed);
    if leading_reasoning_tag_re().is_match(stripped) {
        return String::new();
    }
    let first_line = stripped.lines().next().unwrap_or("");
    let mut title = first_line
        .trim()
        .trim_matches(['"', '\'', '`', '“', '”', '‘', '’'])
        .to_string();
    loop {
        let next = title
            .trim_end_matches(['.', ',', ';', ':', '!', '?'])
            .trim_end()
            .to_string();
        if next.len() == title.len() {
            break;
        }
        title = next;
    }
    title
}

/// Async generator producing concise chat titles via an LLM with CAS rename protection.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoTitleGenerator;

impl AutoTitleGenerator {
    /// Truncate `user_message` to [`MAX_TITLE_INPUT_CHARS`] Unicode scalar values.
    pub fn truncate_input(user_message: &str) -> String {
        user_message
            .trim()
            .chars()
            .take(MAX_TITLE_INPUT_CHARS)
            .collect()
    }

    /// Ask `model` to generate a title for `user_message` within `timeout_secs`.
    pub async fn generate_title(
        model: &dyn ChatModel,
        user_message: &str,
        timeout_secs: f64,
    ) -> Result<Option<String>> {
        let trimmed = user_message.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.starts_with(PROACTIVE_MESSAGE_PREFIX) {
            return Ok(Some(PROACTIVE_CHAT_TITLE.to_string()));
        }
        let truncated = Self::truncate_input(trimmed);
        let req = ChatRequest {
            model: model.model_id().to_string(),
            messages: vec![Message::system(TITLE_PROMPT), Message::user(truncated)],
            stream: false,
            ..ChatRequest::default()
        };
        let timeout = Duration::from_secs_f64(timeout_secs.max(0.1));
        let resp = tokio::time::timeout(timeout, model.complete(req))
            .await
            .map_err(|_| {
                QwenPawError::ModelTimeout(format!(
                    "Title generation timed out after {timeout_secs:.1}s"
                ))
            })??;
        let cleaned = clean_generated_title(&resp.content);
        if cleaned.is_empty() {
            Ok(None)
        } else {
            Ok(Some(cleaned))
        }
    }

    /// Generate a title and atomically apply it only if `chat.name == placeholder_name`.
    pub async fn generate_and_update_title(
        chat_service: &ChatService,
        chat_id: &str,
        user_message: &str,
        placeholder_name: &str,
        model: Option<&dyn ChatModel>,
        auto_title_cfg: &AutoTitleConfig,
    ) -> Result<Option<ChatSpec>> {
        let trimmed = user_message.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let title = if trimmed.starts_with(PROACTIVE_MESSAGE_PREFIX) {
            PROACTIVE_CHAT_TITLE.to_string()
        } else {
            if !auto_title_cfg.enabled {
                return Ok(None);
            }
            let Some(m) = model else {
                return Ok(None);
            };
            let Some(generated) =
                Self::generate_title(m, trimmed, auto_title_cfg.timeout_seconds).await?
            else {
                return Ok(None);
            };
            generated
        };

        chat_service
            .patch_chat_if_name_matches(
                chat_id,
                placeholder_name,
                ChatUpdate {
                    name: Some(title),
                    pinned: None,
                    group_id: None,
                },
            )
            .await
    }

    /// Best-effort wrapper swallowing errors so title failures never break chat turns.
    pub async fn generate_and_update_title_best_effort(
        chat_service: &ChatService,
        chat_id: &str,
        user_message: &str,
        placeholder_name: &str,
        model: Option<&dyn ChatModel>,
        auto_title_cfg: &AutoTitleConfig,
    ) -> Option<ChatSpec> {
        Self::generate_and_update_title(
            chat_service,
            chat_id,
            user_message,
            placeholder_name,
            model,
            auto_title_cfg,
        )
        .await
        .ok()
        .flatten()
    }
}

// ---------------------------------------------------------------------------
// ChatService (`app/chats/manager.py` + `api.py`)
// ---------------------------------------------------------------------------

/// High-level async chat lifecycle, groups, history pagination, steer queue,
/// fork, project-dir binding, and thinking settings service.
#[derive(Clone)]
pub struct ChatService {
    pub repo: Arc<JsonChatRepository>,
    pub transcripts: Arc<TranscriptStore>,
    pub token_usage: Arc<TokenUsageManager>,
    event_store: Option<Arc<ConversationEventStore>>,
    agent_id: String,
    workspace_dir: Option<PathBuf>,
    in_process_lock: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for ChatService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatService")
            .field("repo_path", &self.repo.path())
            .field("transcripts_path", &self.transcripts.path())
            .field("agent_id", &self.agent_id)
            .finish()
    }
}

impl ChatService {
    pub fn new(
        repo: Arc<JsonChatRepository>,
        transcripts: Arc<TranscriptStore>,
        token_usage: Arc<TokenUsageManager>,
    ) -> Self {
        let workspace_dir = repo.path().parent().map(Path::to_path_buf);
        Self {
            repo,
            transcripts,
            token_usage,
            event_store: None,
            agent_id: "default".to_string(),
            workspace_dir,
            in_process_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn with_event_store(mut self, event_store: Arc<ConversationEventStore>) -> Self {
        self.event_store = Some(event_store);
        self
    }

    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = agent_id.into();
        self
    }

    pub fn with_workspace_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.workspace_dir = Some(dir.into());
        self
    }

    pub fn repository(&self) -> &dyn ChatRepository {
        self.repo.as_ref()
    }

    pub fn event_store(&self) -> Option<&Arc<ConversationEventStore>> {
        self.event_store.as_ref()
    }

    pub fn steers(&self) -> SteerStore<'_> {
        self.transcripts.steers()
    }

    // ----- Chat CRUD -----

    /// Create a new chat, ALWAYS generating fresh UUIDv4 `id` and `storage_id`
    /// and assigning `group_id` from `spec.source.default_group_id()` when `None`.
    pub async fn create_chat(&self, spec: ChatSpec) -> Result<ChatSpec> {
        self.create_chat_with_options(spec, false).await
    }

    /// Create a new chat, preserving caller-supplied `id`/`storage_id` only when
    /// `preserve_id` is explicitly `true` (for internal callers such as fork/import).
    pub async fn create_chat_with_options(
        &self,
        mut spec: ChatSpec,
        preserve_id: bool,
    ) -> Result<ChatSpec> {
        let _guard = self.in_process_lock.lock().await;
        if !preserve_id {
            let fresh = Uuid::new_v4().to_string();
            spec.id = fresh.clone();
            spec.storage_id = fresh;
        } else {
            if spec.id.trim().is_empty() {
                spec.id = Uuid::new_v4().to_string();
            }
            if spec.storage_id.trim().is_empty() {
                spec.storage_id = spec.id.clone();
            }
        }
        if spec.channel.trim().is_empty() {
            spec.channel = DEFAULT_CHANNEL.to_string();
        }
        if spec.group_id.is_none() {
            spec.group_id = Some(spec.source.default_group_id().to_string());
        }
        spec.validate()?;

        let cf = self.repo.load().await?;
        if !spec.session_id.is_empty() {
            if let Some(existing) = cf.chats.iter().find(|c| {
                c.session_id == spec.session_id
                    && c.user_id == spec.user_id
                    && c.channel == spec.channel
                    && c.id != spec.id
            }) {
                return Ok(existing.clone());
            }
        }
        if let Some(ref gid) = spec.group_id {
            if !cf.groups.iter().any(|g| &g.id == gid) {
                return Err(QwenPawError::Validation(format!(
                    "Unknown chat group: {gid}"
                )));
            }
        }

        if let Some(ref parent_id) = spec.parent_chat_id {
            if let Some(parent) = cf.chats.iter().find(|c| &c.id == parent_id) {
                let root_id = parent
                    .fork_name_root_id
                    .clone()
                    .unwrap_or_else(|| parent.id.clone());
                let base = strip_fork_suffix(&parent.name);
                let next_num = cf
                    .chats
                    .iter()
                    .filter(|c| c.fork_name_root_id.as_deref() == Some(&root_id))
                    .filter_map(|c| parse_fork_suffix(&base, &c.name))
                    .max()
                    .unwrap_or(0)
                    + 1;
                spec.name = truncate_chat_name(&format!("{base} ({next_num})"));
                spec.fork_name_root_id = Some(root_id);
            }
        }

        self.repo.upsert_chat(spec).await
    }

    /// Look up an existing chat by `(session_id, user_id, channel)` or create a new one.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_or_create_chat(
        &self,
        session_id: &str,
        user_id: &str,
        channel: &str,
        name: Option<&str>,
        source: SessionSource,
        group_id: Option<String>,
        parent_session_id: Option<String>,
        root_session_id: Option<String>,
    ) -> Result<ChatSpec> {
        let resolved_channel = if channel.trim().is_empty() {
            DEFAULT_CHANNEL
        } else {
            channel
        };
        if let Some(existing) = self
            .repo
            .get_chat(session_id, user_id, resolved_channel)
            .await?
        {
            return Ok(existing);
        }
        let mut spec = ChatSpec::new(session_id, user_id);
        spec.channel = resolved_channel.to_string();
        if let Some(n) = name {
            spec.name = truncate_chat_name(n);
        }
        spec.source = source;
        spec.group_id = Some(group_id.unwrap_or_else(|| source.default_group_id().to_string()));
        spec.parent_session_id = parent_session_id;
        spec.root_session_id = root_session_id;
        self.create_chat(spec).await
    }

    pub async fn get_chat(&self, chat_id: &str) -> Result<Option<ChatSpec>> {
        self.repo.get_chat_by_id(chat_id).await
    }

    pub async fn get_chat_by_session(
        &self,
        session_id: &str,
        channel: &str,
        user_id: Option<&str>,
    ) -> Result<Option<ChatSpec>> {
        let chats = self.repo.filter_chats(None, Some(channel), None).await?;
        let best = chats
            .into_iter()
            .filter(|c| c.session_id == session_id)
            .filter(|c| user_id.is_none_or(|u| u.is_empty() || c.user_id == u))
            .max_by_key(|c| c.updated_at);
        Ok(best)
    }

    pub async fn list_chats(
        &self,
        user_id: Option<&str>,
        channel: Option<&str>,
        archived: Option<bool>,
        include_app_owned: bool,
    ) -> Result<Vec<ChatSpec>> {
        self.list_chats_with_status_fn(user_id, channel, archived, include_app_owned, |_| None)
            .await
    }

    pub async fn list_chats_with_status_map(
        &self,
        user_id: Option<&str>,
        channel: Option<&str>,
        archived: Option<bool>,
        include_app_owned: bool,
        live_statuses: &HashMap<String, String>,
    ) -> Result<Vec<ChatSpec>> {
        self.list_chats_with_status_fn(user_id, channel, archived, include_app_owned, |id| {
            live_statuses.get(id).cloned()
        })
        .await
    }

    pub async fn list_chats_with_status_fn<F>(
        &self,
        user_id: Option<&str>,
        channel: Option<&str>,
        archived: Option<bool>,
        include_app_owned: bool,
        mut status_fn: F,
    ) -> Result<Vec<ChatSpec>>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut chats = self.repo.filter_chats(user_id, channel, archived).await?;
        if !include_app_owned {
            chats.retain(|c| !is_app_owned_chat(c));
        }
        for spec in &mut chats {
            if let Some(status) = status_fn(&spec.id) {
                spec.status = status;
            }
        }
        Ok(chats)
    }

    pub async fn patch_chat(&self, chat_id: &str, patch: ChatUpdate) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let chat_id_owned = chat_id.to_string();
        self.repo
            .mutate(move |cf| apply_patch_in_file(cf, &chat_id_owned, patch, None))
            .await
    }

    /// Compare-and-set on `ChatSpec.name` so background tasks (e.g. auto-title)
    /// never overwrite a user-chosen rename.
    pub async fn patch_chat_if_name_matches(
        &self,
        chat_id: &str,
        expected_name: &str,
        patch: ChatUpdate,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let chat_id_owned = chat_id.to_string();
        let expected_owned = expected_name.to_string();
        self.repo
            .mutate(move |cf| apply_patch_in_file(cf, &chat_id_owned, patch, Some(&expected_owned)))
            .await
    }

    pub async fn touch_chat(&self, chat_id: &str) -> Result<Option<ChatSpec>> {
        self.patch_chat(chat_id, ChatUpdate::default()).await
    }

    pub async fn mark_chat_finished(
        &self,
        chat_id: &str,
        finished_at: DateTime<Utc>,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                if chat
                    .last_finished_at
                    .is_some_and(|existing| existing >= finished_at)
                {
                    return Ok(Some(chat.clone()));
                }
                chat.last_finished_at = Some(finished_at);
                if finished_at > chat.updated_at {
                    chat.updated_at = finished_at;
                }
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn delete_chat(&self, chat_id: &str) -> Result<bool> {
        self.batch_delete_chats(&[chat_id.to_string()]).await
    }

    pub async fn batch_delete_chats(&self, chat_ids: &[String]) -> Result<bool> {
        if chat_ids.is_empty() {
            return Ok(false);
        }
        let _guard = self.in_process_lock.lock().await;
        self.repo.delete_chats(chat_ids).await
    }

    pub async fn archive_chat(
        &self,
        chat_id: &str,
        check_status: Option<&str>,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        if check_status == Some("running") {
            return Err(QwenPawError::AgentState(
                "Chat is currently in progress, cannot archive".to_string(),
            ));
        }
        let cid = chat_id.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                if !chat.archived() {
                    chat.archived_at = Some(Utc::now());
                }
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn unarchive_chat(&self, chat_id: &str) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                if chat.archived() {
                    chat.archived_at = None;
                }
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn batch_archive_chats(
        &self,
        chat_ids: &[String],
        live_statuses: Option<&HashMap<String, String>>,
    ) -> Result<BatchArchiveResult> {
        self.batch_archive_chats_with(chat_ids, |id| {
            live_statuses.and_then(|m| m.get(id)).cloned()
        })
        .await
    }

    pub async fn batch_archive_chats_with<F>(
        &self,
        chat_ids: &[String],
        mut status_fn: F,
    ) -> Result<BatchArchiveResult>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if chat_ids.len() > MAX_BATCH_SIZE {
            return Err(QwenPawError::Validation(format!(
                "Batch size {} exceeds maximum of {MAX_BATCH_SIZE}",
                chat_ids.len()
            )));
        }
        let _guard = self.in_process_lock.lock().await;
        let mut statuses = HashMap::with_capacity(chat_ids.len());
        for id in chat_ids {
            if let Some(st) = status_fn(id) {
                statuses.insert(id.clone(), st);
            }
        }
        let ids_owned = chat_ids.to_vec();
        self.repo
            .mutate(move |cf| {
                let mut result = BatchArchiveResult::default();
                let now = Utc::now();
                for id in &ids_owned {
                    let Some(chat) = cf.chats.iter_mut().find(|c| &c.id == id) else {
                        result.failed.push(BatchFailure {
                            chat_id: id.clone(),
                            reason: BatchFailureReason::NotFound,
                            message: format!("Chat not found: {id}"),
                        });
                        continue;
                    };
                    let effective_status = statuses
                        .get(id)
                        .map(String::as_str)
                        .unwrap_or(chat.status.as_str());
                    if effective_status == "running" {
                        result.failed.push(BatchFailure {
                            chat_id: id.clone(),
                            reason: BatchFailureReason::InProgress,
                            message: "Chat is running".to_string(),
                        });
                        continue;
                    }
                    if !chat.archived() {
                        chat.archived_at = Some(now);
                    }
                    result.succeeded.push(id.clone());
                }
                Ok(result)
            })
            .await
    }

    pub async fn batch_unarchive_chats(&self, chat_ids: &[String]) -> Result<BatchArchiveResult> {
        if chat_ids.len() > MAX_BATCH_SIZE {
            return Err(QwenPawError::Validation(format!(
                "Batch size {} exceeds maximum of {MAX_BATCH_SIZE}",
                chat_ids.len()
            )));
        }
        let _guard = self.in_process_lock.lock().await;
        let ids_owned = chat_ids.to_vec();
        self.repo
            .mutate(move |cf| {
                let mut result = BatchArchiveResult::default();
                for id in &ids_owned {
                    let Some(chat) = cf.chats.iter_mut().find(|c| &c.id == id) else {
                        result.failed.push(BatchFailure {
                            chat_id: id.clone(),
                            reason: BatchFailureReason::NotFound,
                            message: format!("Chat not found: {id}"),
                        });
                        continue;
                    };
                    if chat.archived() {
                        chat.archived_at = None;
                    }
                    result.succeeded.push(id.clone());
                }
                Ok(result)
            })
            .await
    }

    /// Check whether `turn_id` is a valid settled fork boundary for `chat_id`.
    pub async fn fork_capability(
        &self,
        chat_id: &str,
        turn_id: &str,
    ) -> Result<ForkCapabilityView> {
        let Some(chat) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        if is_app_owned_chat(&chat) {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        }
        let can_steer_fork = self
            .transcripts
            .steers()
            .can_fork_turn(&chat.session_id, turn_id)?;
        if !can_steer_fork {
            return Ok(ForkCapabilityView {
                can_fork: false,
                reason: Some("Incomplete turn boundary".to_string()),
            });
        }
        let available = self.read_turn_fork_status(&chat.session_id, turn_id)?;
        Ok(ForkCapabilityView {
            can_fork: available,
            reason: if available {
                None
            } else {
                Some("Incomplete turn boundary".to_string())
            },
        })
    }

    /// Fork `chat_id` at `turn_id` (or at the latest settled turn if `None`),
    /// copying transcript turns/messages up to that boundary into a new independent chat.
    pub async fn fork_chat(&self, chat_id: &str, turn_id: Option<&str>) -> Result<ChatSpec> {
        let Some(parent) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        if is_app_owned_chat(&parent) {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        }

        let target_turns = self.read_session_turns_for_fork(&parent.session_id, turn_id)?;
        if let Some(tid) = turn_id {
            if !self
                .transcripts
                .steers()
                .can_fork_turn(&parent.session_id, tid)?
            {
                return Err(QwenPawError::AgentState(format!(
                    "Turn '{tid}' has pending steers and cannot be forked"
                )));
            }
        }

        let child_id = Uuid::new_v4().to_string();
        let child_session_id = format!("fork-{child_id}");
        let mut child = ChatSpec::new(&child_session_id, &parent.user_id);
        child.id = child_id.clone();
        child.storage_id = child_id;
        child.name = parent.name.clone();
        child.channel = parent.channel.clone();
        child.meta = parent
            .meta
            .iter()
            .filter(|(k, _)| k.as_str() != "deletion_pending")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        child.source = parent.source;
        child.group_id = parent.group_id.clone();
        child.parent_session_id = Some(parent.session_id.clone());
        child.root_session_id = Some(
            parent
                .root_session_id
                .clone()
                .unwrap_or_else(|| parent.session_id.clone()),
        );
        child.parent_chat_id = Some(parent.id.clone());

        if let Some(last_turn) = target_turns.last() {
            child.fork_turn_id = Some(last_turn.turn_id.clone());
            child.fork_turn_seq = u64::try_from(last_turn.turn_seq.max(1)).ok();
        } else if let Some(tid) = turn_id {
            child.fork_turn_id = Some(tid.to_string());
            child.fork_turn_seq = Some(1);
        }

        if !target_turns.is_empty() {
            self.transcripts.ensure_session(
                &child.session_id,
                &child.storage_id,
                &child.user_id,
                &child.channel,
            )?;
            for turn in &target_turns {
                self.transcripts.begin_turn(
                    &child.session_id,
                    &turn.turn_id,
                    turn.replaces_turn_id.as_deref(),
                )?;
                for (msg, client_msg_id) in &turn.messages {
                    self.transcripts.append_message(
                        &child.session_id,
                        &turn.turn_id,
                        msg,
                        client_msg_id.as_deref(),
                    )?;
                }
                let status = match turn.status.as_str() {
                    "cancelled" => TurnStatus::Cancelled,
                    "failed" => TurnStatus::Failed,
                    _ => TurnStatus::Completed,
                };
                self.transcripts.finish_turn(
                    &child.session_id,
                    &turn.turn_id,
                    status,
                    turn.error_json.as_deref(),
                )?;
            }
            if let Some(snapshot) = self.transcripts.load_runtime_snapshot(&parent.session_id)? {
                self.transcripts
                    .save_runtime_snapshot(&child.session_id, &snapshot)?;
            }
        }

        self.create_chat_with_options(child, true).await
    }

    /// Resolve a chat reference (`chat_id` or current-agent `session_id`) within this workspace.
    pub async fn resolve_chat(
        &self,
        agent_id: &str,
        reference_id: &str,
        current_agent_id: Option<&str>,
    ) -> Result<ChatResolution> {
        let chats = self.repo.list_chats().await?;
        let mut exact = Vec::new();
        let mut aliases = Vec::new();
        for chat in chats {
            if is_app_owned_chat(&chat) {
                continue;
            }
            if chat.id == reference_id {
                exact.push(ChatResolution {
                    agent_id: agent_id.to_string(),
                    chat,
                });
            } else if current_agent_id == Some(agent_id) && chat.session_id == reference_id {
                aliases.push(ChatResolution {
                    agent_id: agent_id.to_string(),
                    chat,
                });
            }
        }
        let mut matches = if exact.is_empty() { aliases } else { exact };
        if matches.is_empty() {
            return Err(QwenPawError::NotFound(format!(
                "Chat not found: {reference_id}"
            )));
        }
        if matches.len() != 1 {
            return Err(QwenPawError::Validation(format!(
                "Chat reference is ambiguous: {reference_id}"
            )));
        }
        Ok(matches.remove(0))
    }

    // ----- Chat Groups CRUD -----

    pub async fn list_groups(&self) -> Result<Vec<ChatGroup>> {
        let _guard = self.in_process_lock.lock().await;
        let cf = self.repo.load().await?;
        Ok(ordered_groups(&cf.groups))
    }

    pub async fn create_group(&self, name: &str) -> Result<ChatGroup> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(QwenPawError::Validation(
                "Group name cannot be empty".to_string(),
            ));
        }
        if trimmed.chars().count() > CHAT_GROUP_NAME_MAX_LENGTH {
            return Err(QwenPawError::Validation(format!(
                "Group name must be at most {CHAT_GROUP_NAME_MAX_LENGTH} characters"
            )));
        }
        let _guard = self.in_process_lock.lock().await;
        let name_owned = trimmed.to_string();
        self.repo
            .mutate(move |cf| {
                let next_order = cf
                    .groups
                    .iter()
                    .map(|g| g.order.saturating_add(1))
                    .max()
                    .unwrap_or(0);
                let group = ChatGroup {
                    id: Uuid::new_v4().to_string(),
                    name: name_owned,
                    order: next_order,
                    kind: ChatGroupKind::Custom,
                    source: None,
                    pinned: false,
                };
                cf.groups.push(group.clone());
                Ok(group)
            })
            .await
    }

    pub async fn update_group(
        &self,
        group_id: &str,
        patch: ChatGroupUpdate,
    ) -> Result<Option<ChatGroup>> {
        if patch.name.is_none() && patch.pinned.is_none() {
            return Err(QwenPawError::Validation(
                "At least one group field must be provided".to_string(),
            ));
        }
        let normalized_name = match patch.name {
            Some(ref n) => {
                let t = n.trim();
                if t.is_empty() {
                    return Err(QwenPawError::Validation(
                        "Group name cannot be empty".to_string(),
                    ));
                }
                if t.chars().count() > CHAT_GROUP_NAME_MAX_LENGTH {
                    return Err(QwenPawError::Validation(format!(
                        "Group name must be at most {CHAT_GROUP_NAME_MAX_LENGTH} characters"
                    )));
                }
                Some(t.to_string())
            }
            None => None,
        };
        let pinned = patch.pinned;
        let gid = group_id.to_string();
        let _guard = self.in_process_lock.lock().await;
        self.repo
            .mutate(move |cf| {
                let Some(group) = cf.groups.iter_mut().find(|g| g.id == gid) else {
                    return Ok(None);
                };
                if is_fixed_source_group(group) {
                    return Err(QwenPawError::Validation(
                        "Source groups cannot be changed".to_string(),
                    ));
                }
                if let Some(new_name) = normalized_name {
                    group.name = new_name;
                }
                if let Some(p) = pinned {
                    group.pinned = p;
                }
                Ok(Some(group.clone()))
            })
            .await
    }

    pub async fn delete_group(&self, group_id: &str) -> Result<bool> {
        let _guard = self.in_process_lock.lock().await;
        let gid = group_id.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(pos) = cf.groups.iter().position(|g| g.id == gid) else {
                    return Ok(false);
                };
                if cf.groups[pos].kind != ChatGroupKind::Custom {
                    return Err(QwenPawError::Validation(
                        "Built-in chat groups cannot be deleted".to_string(),
                    ));
                }
                cf.groups.remove(pos);
                let now = Utc::now();
                for chat in &mut cf.chats {
                    if chat.group_id.as_deref() == Some(gid.as_str()) {
                        chat.group_id = Some(chat.source.default_group_id().to_string());
                        chat.updated_at = now;
                    }
                }
                let mut idx_pairs: Vec<(usize, u64)> = cf
                    .groups
                    .iter()
                    .enumerate()
                    .map(|(i, g)| (i, g.order))
                    .collect();
                idx_pairs.sort_by_key(|&(_, order)| order);
                for (new_order, (orig_idx, _)) in idx_pairs.into_iter().enumerate() {
                    cf.groups[orig_idx].order = new_order as u64;
                }
                Ok(true)
            })
            .await
    }

    pub async fn reorder_groups(&self, group_ids: &[String]) -> Result<Vec<ChatGroup>> {
        let _guard = self.in_process_lock.lock().await;
        let ordered_ids = group_ids.to_vec();
        self.repo
            .mutate(move |cf| {
                let mut seen = HashSet::new();
                for id in &ordered_ids {
                    if !seen.insert(id.as_str()) {
                        return Err(QwenPawError::Validation(
                            "Group order contains duplicate IDs".to_string(),
                        ));
                    }
                }
                let current: HashMap<String, ChatGroup> = cf
                    .groups
                    .iter()
                    .map(|g| (g.id.clone(), g.clone()))
                    .collect();
                if seen.len() != current.len() || !seen.iter().all(|id| current.contains_key(*id)) {
                    return Err(QwenPawError::Validation(
                        "Group order must contain every group ID".to_string(),
                    ));
                }
                let fixed_ids: Vec<String> = ordered_groups(&cf.groups)
                    .into_iter()
                    .filter(is_fixed_source_group)
                    .map(|g| g.id)
                    .collect();
                if ordered_ids.len() < fixed_ids.len()
                    || ordered_ids[ordered_ids.len() - fixed_ids.len()..] != fixed_ids[..]
                {
                    return Err(QwenPawError::Validation(
                        "Source groups must remain at the end".to_string(),
                    ));
                }
                cf.groups = ordered_ids
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, id)| {
                        current.get(id).cloned().map(|mut g| {
                            g.order = idx as u64;
                            g
                        })
                    })
                    .collect();
                Ok(ordered_groups(&cf.groups))
            })
            .await
    }

    pub async fn assign_group(&self, chat_ids: &[String], group_id: Option<&str>) -> Result<usize> {
        let _guard = self.in_process_lock.lock().await;
        self.repo.assign_group(chat_ids, group_id).await
    }

    // ----- History & Message Paging -----

    pub async fn get_chat_history(
        &self,
        chat_id: &str,
        full_history: bool,
        live_status: Option<&str>,
        include_app_owned: bool,
    ) -> Result<ChatHistory> {
        let chat = self.require_chat(chat_id, include_app_owned).await?;
        let status = live_status.unwrap_or(&chat.status).to_string();
        let context_state = self
            .transcripts
            .load_runtime_snapshot(&chat.session_id)?
            .map(|snap| ChatContextState {
                generation: snap.context_generation,
                usage: snap.current_usage,
            });

        let limit = if full_history { 100 } else { 5 };
        let mut page = self
            .transcripts
            .page_messages(&chat.session_id, None, limit)?;

        if full_history {
            let mut all_messages = page.messages.clone();
            while page.has_more {
                let Some(ref cursor) = page.next_before else {
                    break;
                };
                page = self
                    .transcripts
                    .page_messages(&chat.session_id, Some(cursor), 100)?;
                let mut combined = page.messages.clone();
                combined.append(&mut all_messages);
                all_messages = combined;
            }
            return Ok(ChatHistory {
                messages: all_messages,
                status,
                steer_scope: self.steer_scope_for(&chat),
                steer: None,
                turn_fork_capabilities: self
                    .fork_capabilities_for_messages(&chat)
                    .unwrap_or_default(),
                history: Some(ChatHistoryMetadata::default()),
                context_state,
            });
        }

        let next_before = page
            .next_before
            .as_ref()
            .map(encode_transcript_cursor)
            .transpose()?;
        let snapshot = Some(format!(
            "{}:{}",
            page.snapshot_turn_seq, page.snapshot_event_seq
        ));

        Ok(ChatHistory {
            messages: page.messages,
            status,
            steer_scope: self.steer_scope_for(&chat),
            steer: None,
            turn_fork_capabilities: self
                .fork_capabilities_for_messages(&chat)
                .unwrap_or_default(),
            history: Some(ChatHistoryMetadata {
                has_more: page.has_more,
                next_before,
                snapshot,
                migration_pending: false,
            }),
            context_state,
        })
    }

    pub async fn get_chat_messages(
        &self,
        chat_id: &str,
        before: Option<&str>,
        limit: usize,
        max_bytes: Option<usize>,
        include_app_owned: bool,
    ) -> Result<ChatMessagePage> {
        let chat = self.require_chat(chat_id, include_app_owned).await?;
        let budget = max_bytes.unwrap_or(DEFAULT_MESSAGE_PAGE_MAX_BYTES);
        if budget < MIN_MESSAGE_PAGE_MAX_BYTES {
            return Err(QwenPawError::Validation(
                "History page byte limit is too small".to_string(),
            ));
        }
        let cursor = before.map(decode_transcript_cursor).transpose()?;
        let bounded_limit = limit.clamp(1, 100);
        let page =
            self.transcripts
                .page_messages(&chat.session_id, cursor.as_ref(), bounded_limit)?;

        let payload_budget = budget.saturating_sub(PAGE_ENVELOPE_RESERVE_BYTES).max(1);
        let mut messages = page.messages;
        let mut has_more = page.has_more;
        let mut next_cursor = page.next_before;

        // Enforce byte budget from newest message backward.
        let mut total_bytes: usize = messages
            .iter()
            .map(|m| serde_json::to_vec(m).map(|v| v.len()).unwrap_or(0))
            .sum();
        if total_bytes > payload_budget {
            while messages.len() > 1 && total_bytes > payload_budget {
                let removed = messages.remove(0);
                let removed_bytes = serde_json::to_vec(&removed).map(|v| v.len()).unwrap_or(0);
                total_bytes = total_bytes.saturating_sub(removed_bytes);
                has_more = true;
            }
            if total_bytes > payload_budget {
                return Err(QwenPawError::Validation(
                    "History page byte limit is too small".to_string(),
                ));
            }
            if let Some(oldest) = messages.first() {
                if let Some((turn_seq, ordinal)) =
                    self.lookup_message_position(&chat.session_id, &oldest.id)
                {
                    next_cursor = Some(TranscriptCursor {
                        turn_seq,
                        ordinal,
                        content_before: 0,
                        text_before: 0,
                        snapshot_turn_seq: Some(page.snapshot_turn_seq),
                        snapshot_event_seq: Some(page.snapshot_event_seq),
                    });
                }
            }
        }

        let next_before = next_cursor
            .as_ref()
            .map(encode_transcript_cursor)
            .transpose()?;
        let snapshot = Some(format!(
            "{}:{}",
            page.snapshot_turn_seq, page.snapshot_event_seq
        ));

        Ok(ChatMessagePage {
            has_more,
            next_before,
            snapshot,
            migration_pending: false,
            steer_scope: self.steer_scope_for(&chat),
            steer: None,
            turn_fork_capabilities: self
                .fork_capabilities_for_messages(&chat)
                .unwrap_or_default(),
            messages,
        })
    }

    pub async fn get_chat_user_messages(
        &self,
        chat_id: &str,
        before: Option<&str>,
        limit: usize,
        include_app_owned: bool,
    ) -> Result<ChatUserMessagePage> {
        let chat = self.require_chat(chat_id, include_app_owned).await?;
        let cursor = before.map(decode_transcript_cursor).transpose()?;
        let bounded_limit = limit.clamp(1, 1000);
        let page = self.transcripts.page_user_messages(
            &chat.session_id,
            cursor.as_ref(),
            bounded_limit,
        )?;

        let items = page
            .items
            .into_iter()
            .map(|item| {
                let anchor = encode_transcript_cursor(&item.anchor)?;
                Ok(ChatUserMessage {
                    message_id: item.message_id,
                    client_message_id: item.client_message_id,
                    preview: item.preview,
                    created_at: item.created_at,
                    anchor,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let next_before = page
            .next_before
            .as_ref()
            .map(encode_transcript_cursor)
            .transpose()?;
        let snapshot = Some(format!(
            "{}:{}",
            page.snapshot_turn_seq, page.snapshot_event_seq
        ));

        Ok(ChatUserMessagePage {
            has_more: page.has_more,
            next_before,
            snapshot,
            migration_pending: false,
            items,
            total: page.total,
        })
    }

    pub async fn get_chat_user_message_text(
        &self,
        chat_id: &str,
        message_id: &str,
    ) -> Result<String> {
        let chat = self.require_chat(chat_id, false).await?;
        let mut before: Option<TranscriptCursor> = None;
        loop {
            let page = self
                .transcripts
                .page_messages(&chat.session_id, before.as_ref(), 100)?;
            for msg in &page.messages {
                if msg.id == message_id && msg.role == Some(Role::User) {
                    return Ok(msg.text_content());
                }
            }
            if !page.has_more {
                break;
            }
            before = page.next_before;
            if before.is_none() {
                break;
            }
        }
        Err(QwenPawError::NotFound("Message not found".to_string()))
    }

    // ----- Project Directory Bindings, Model & Thinking -----

    pub async fn set_project_dir(
        &self,
        chat_id: &str,
        project_dir: Option<&str>,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        let dir_owned = project_dir.map(str::to_string);
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                let mut runtime = chat
                    .meta
                    .get("runtime_context")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                match dir_owned {
                    None => {
                        runtime.remove("project_dir");
                    }
                    Some(val) => {
                        runtime.insert("project_dir".to_string(), Value::String(val));
                    }
                }
                if runtime.is_empty() {
                    chat.meta.remove("runtime_context");
                } else {
                    chat.meta
                        .insert("runtime_context".to_string(), Value::Object(runtime));
                }
                chat.updated_at = Utc::now();
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn set_session_project_dirs(
        &self,
        chat_id: &str,
        project_dirs: Option<Vec<ProjectDirInput>>,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                let mut runtime = chat
                    .meta
                    .get("runtime_context")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                match project_dirs {
                    Some(dirs) if !dirs.is_empty() => {
                        let arr: Vec<Value> = dirs
                            .into_iter()
                            .map(|d| {
                                serde_json::json!({
                                    "path": d.path,
                                    "label": d.label,
                                })
                            })
                            .collect();
                        runtime.insert("project_dirs".to_string(), Value::Array(arr));
                    }
                    _ => {
                        runtime.remove("project_dirs");
                    }
                }
                runtime.remove("project_dir");
                runtime.remove("project_name");
                if runtime.is_empty() {
                    chat.meta.remove("runtime_context");
                } else {
                    chat.meta
                        .insert("runtime_context".to_string(), Value::Object(runtime));
                }
                chat.updated_at = Utc::now();
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn get_project_dirs(
        &self,
        chat_id: &str,
        workspace_dir: &Path,
        agent_config: Option<&AgentProfileConfig>,
    ) -> Result<ProjectDirsView> {
        let Some(chat) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        Ok(build_project_dirs_view(&chat, workspace_dir, agent_config))
    }

    pub async fn bind_project_dirs(
        &self,
        chat_id: &str,
        workspace_dir: &Path,
        agent_config: Option<&AgentProfileConfig>,
        dirs: Vec<ProjectDirInput>,
    ) -> Result<ProjectDirsView> {
        if dirs.is_empty() {
            return Err(QwenPawError::Validation(
                "project_dirs must contain at least one valid entry".to_string(),
            ));
        }
        if dirs.len() > MAX_PROJECT_DIRS {
            return Err(QwenPawError::Validation(format!(
                "Too many project dirs (max {MAX_PROJECT_DIRS})"
            )));
        }

        let mut normalized = Vec::new();
        let mut seen = HashSet::new();
        for entry in dirs {
            let trimmed = entry.path.trim();
            if trimmed.is_empty() {
                return Err(QwenPawError::Validation(
                    "project_dirs entries must have a non-empty path".to_string(),
                ));
            }
            let path = PathBuf::from(trimmed);
            if !path.is_dir() {
                return Err(QwenPawError::Validation(format!(
                    "Not a directory: {}",
                    path.display()
                )));
            }
            let canon = normalize_resolved_path(fs::canonicalize(&path).unwrap_or(path));
            let key = normalize_dir_compare_key(&canon);
            if !seen.insert(key) {
                continue;
            }
            let label = entry
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.chars()
                        .take(MAX_PROJECT_DIR_LABEL_LENGTH)
                        .collect::<String>()
                });
            normalized.push(ProjectDirInput {
                path: canon.to_string_lossy().into_owned(),
                label,
            });
            if normalized.len() >= MAX_PROJECT_DIRS {
                break;
            }
        }

        if normalized.is_empty() {
            return Err(QwenPawError::Validation(
                "project_dirs must contain at least one valid entry".to_string(),
            ));
        }

        let Some(updated) = self
            .set_session_project_dirs(chat_id, Some(normalized))
            .await?
        else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        Ok(build_project_dirs_view(
            &updated,
            workspace_dir,
            agent_config,
        ))
    }

    pub async fn clear_project_dirs(
        &self,
        chat_id: &str,
        workspace_dir: &Path,
        agent_config: Option<&AgentProfileConfig>,
    ) -> Result<ProjectDirsView> {
        let Some(updated) = self.set_session_project_dirs(chat_id, None).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        Ok(build_project_dirs_view(
            &updated,
            workspace_dir,
            agent_config,
        ))
    }

    pub async fn set_session_model(
        &self,
        chat_id: &str,
        model: Option<&ModelSlotConfig>,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        let model_val = model.map(serde_json::to_value).transpose()?;
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                let mut runtime = chat
                    .meta
                    .get("runtime_context")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                match model_val {
                    None => {
                        runtime.remove("model");
                        runtime.remove("thinking");
                    }
                    Some(v) => {
                        runtime.insert("model".to_string(), v);
                    }
                }
                if runtime.is_empty() {
                    chat.meta.remove("runtime_context");
                } else {
                    chat.meta
                        .insert("runtime_context".to_string(), Value::Object(runtime));
                }
                chat.updated_at = Utc::now();
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub async fn set_session_thinking(
        &self,
        chat_id: &str,
        preference: &ThinkingControl,
        model_key: &str,
    ) -> Result<Option<ChatSpec>> {
        let _guard = self.in_process_lock.lock().await;
        let cid = chat_id.to_string();
        let pref = preference.clone();
        let mk = model_key.to_string();
        self.repo
            .mutate(move |cf| {
                let Some(chat) = cf.chats.iter_mut().find(|c| c.id == cid) else {
                    return Ok(None);
                };
                let mut runtime = chat
                    .meta
                    .get("runtime_context")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let mut settings = runtime
                    .get("thinking")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if pref.level == ThinkingLevel::Inherit {
                    settings.remove(&mk);
                } else {
                    settings.insert(mk, serde_json::to_value(&pref)?);
                }
                if settings.is_empty() {
                    runtime.remove("thinking");
                } else {
                    runtime.insert("thinking".to_string(), Value::Object(settings));
                }
                if runtime.is_empty() {
                    chat.meta.remove("runtime_context");
                } else {
                    chat.meta
                        .insert("runtime_context".to_string(), Value::Object(runtime));
                }
                chat.updated_at = Utc::now();
                Ok(Some(chat.clone()))
            })
            .await
    }

    pub fn thinking_view(
        &self,
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
        override_pref: Option<&ThinkingControl>,
        model_override: Option<&ModelSlotConfig>,
        meta: Option<&BTreeMap<String, Value>>,
    ) -> ThinkingView {
        thinking_view(
            agent_config,
            provider_mgr,
            override_pref,
            model_override,
            meta,
        )
    }

    /// Resolve thinking view for a specific persisted `chat_id`.
    pub async fn get_chat_thinking_view(
        &self,
        chat_id: &str,
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
    ) -> Result<ThinkingView> {
        let Some(chat) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        let sess_model = session_model_from_meta(&chat.meta);
        Ok(thinking_view(
            agent_config,
            provider_mgr,
            None,
            sess_model.as_ref(),
            Some(&chat.meta),
        ))
    }

    /// Persist a new session thinking preference for `chat_id` after validating against model controls.
    pub async fn put_chat_thinking(
        &self,
        chat_id: &str,
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
        preference: &ThinkingControl,
        expected_model_key: Option<&str>,
    ) -> Result<ThinkingView> {
        let Some(chat) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        let sess_model = session_model_from_meta(&chat.meta);
        let preview = thinking_view(
            agent_config,
            provider_mgr,
            Some(preference),
            sess_model.as_ref(),
            Some(&chat.meta),
        );
        if let Some(expected) = expected_model_key {
            if expected != preview.model_key {
                return Err(QwenPawError::AgentState(
                    "Session model changed; reload its settings".to_string(),
                ));
            }
        }
        if preference.level != ThinkingLevel::Inherit && preview.reason.is_some() {
            return Err(QwenPawError::Validation(
                "Thinking setting is invalid for this model".to_string(),
            ));
        }
        let updated = self
            .set_session_thinking(chat_id, preference, &preview.model_key)
            .await?
            .ok_or_else(|| QwenPawError::NotFound(format!("Chat not found: {chat_id}")))?;
        Ok(thinking_view(
            agent_config,
            provider_mgr,
            None,
            session_model_from_meta(&updated.meta).as_ref(),
            Some(&updated.meta),
        ))
    }

    /// Update a chat's session model override and return its updated [`ThinkingView`].
    pub async fn put_chat_model(
        &self,
        chat_id: &str,
        agent_config: &AgentProfileConfig,
        provider_mgr: &ProviderManager,
        model: Option<&ModelSlotConfig>,
    ) -> Result<ThinkingView> {
        if let Some(m) = model {
            let view = thinking_view(agent_config, provider_mgr, None, Some(m), None);
            if view.provider_id.as_deref() != Some(m.provider_id.as_str())
                || view.model.as_deref() != Some(m.model.as_str())
            {
                return Err(QwenPawError::Validation(
                    "Model provider is unavailable".to_string(),
                ));
            }
        }
        let updated = self
            .set_session_model(chat_id, model)
            .await?
            .ok_or_else(|| QwenPawError::NotFound(format!("Chat not found: {chat_id}")))?;
        Ok(thinking_view(
            agent_config,
            provider_mgr,
            None,
            session_model_from_meta(&updated.meta).as_ref(),
            Some(&updated.meta),
        ))
    }

    // ----- Steer Queue (`get_steer`, `accept_steer`, `cancel_steer`) -----

    pub async fn get_steer(
        &self,
        chat_id: &str,
        turn_id: Option<&str>,
        active_turn_id: Option<&str>,
    ) -> Result<ChatSteerState> {
        let chat = self.require_chat(chat_id, false).await?;
        let target_turn_id = turn_id.or(active_turn_id).map(str::to_string);

        let all_receipts = self.transcripts.steers().history_steers(&chat.session_id)?;
        let abandoned_ids: Vec<String> = all_receipts
            .iter()
            .filter(|r| {
                r.status == SteerStatus::Pending
                    && active_turn_id.is_none_or(|active| r.turn_id != active)
            })
            .map(|r| r.steer_id.clone())
            .collect();
        if !abandoned_ids.is_empty() {
            let _ = self
                .transcripts
                .steers()
                .fail_steers(&abandoned_ids, Some("invocation_lost"));
        }

        let receipts: Vec<SteerEntry> = if let Some(ref tid) = target_turn_id {
            self.transcripts
                .steers()
                .history_steers(&chat.session_id)?
                .into_iter()
                .filter(|r| &r.turn_id == tid)
                .collect()
        } else {
            let all = self.transcripts.steers().history_steers(&chat.session_id)?;
            if let Some(latest_turn) = all.last().map(|r| r.turn_id.clone()) {
                all.into_iter()
                    .filter(|r| r.turn_id == latest_turn)
                    .collect()
            } else {
                Vec::new()
            }
        };

        let needs_sync =
            active_turn_id.is_some() || receipts.iter().any(|r| r.status == SteerStatus::Pending);
        let can_steer = active_turn_id.is_some();
        let reason = if can_steer {
            None
        } else {
            Some("no_active_turn".to_string())
        };

        Ok(ChatSteerState {
            scope: self.steer_scope_for(&chat).unwrap_or_default(),
            turn_id: active_turn_id.map(str::to_string),
            needs_sync,
            can_steer,
            reason,
            receipts,
        })
    }

    pub async fn accept_steer(
        &self,
        chat_id: &str,
        turn_id: &str,
        client_message_id: &str,
        content: Vec<Value>,
        active_turn_id: Option<&str>,
    ) -> Result<SteerEntry> {
        let chat = self.require_chat(chat_id, false).await?;
        if turn_id.trim().is_empty() || client_message_id.trim().is_empty() {
            return Err(QwenPawError::Validation(
                "turn_id and client_message_id are required".to_string(),
            ));
        }
        validate_steer_content(&content)?;

        let existing = self.transcripts.steers().history_steers(&chat.session_id)?;
        for entry in &existing {
            if entry.client_message_id == client_message_id {
                if entry.turn_id != turn_id || entry.content != content {
                    return Err(QwenPawError::AgentState("idempotency_conflict".to_string()));
                }
                return Ok(entry.clone());
            }
        }

        let turn_is_running = if let Some(active) = active_turn_id {
            active == turn_id
        } else {
            self.is_turn_running(&chat.session_id, turn_id)?
        };
        if !turn_is_running {
            return Err(QwenPawError::AgentState("no_active_turn".to_string()));
        }

        let same_turn: Vec<&SteerEntry> =
            existing.iter().filter(|e| e.turn_id == turn_id).collect();
        let pending_count = same_turn
            .iter()
            .filter(|e| e.status == SteerStatus::Pending)
            .count();
        let existing_bytes: usize = same_turn
            .iter()
            .filter_map(|e| serde_json::to_vec(&e.content).ok())
            .map(|b| b.len())
            .sum();
        let new_bytes = serde_json::to_vec(&content)?.len();
        if same_turn.len() >= 32
            || pending_count >= 10
            || existing_bytes.saturating_add(new_bytes) > 128 * 1024
        {
            return Err(QwenPawError::AgentState("capacity_exceeded".to_string()));
        }

        let entry = self.transcripts.steers().accept_steer(
            &chat.session_id,
            turn_id,
            client_message_id,
            content,
        )?;

        if let Some(ref ev_store) = self.event_store {
            let mut ev = NewEvent::new(
                "steer.receipt",
                format!("steer:{client_message_id}:pending"),
                serde_json::to_value(&entry)?,
            );
            ev.turn_id = Some(turn_id.to_string());
            let _ = ev_store.append(ev);
        }

        Ok(entry)
    }

    pub async fn cancel_steer(
        &self,
        chat_id: &str,
        steer_or_client_id: Option<&str>,
        turn_id: Option<&str>,
        reason: Option<&str>,
    ) -> Result<usize> {
        let chat = self.require_chat(chat_id, false).await?;
        let history = self.transcripts.steers().history_steers(&chat.session_id)?;
        let matching_ids: Vec<String> = history
            .into_iter()
            .filter(|e| e.status == SteerStatus::Pending)
            .filter(|e| turn_id.is_none_or(|t| e.turn_id == t))
            .filter(|e| {
                steer_or_client_id.is_none_or(|id| e.steer_id == id || e.client_message_id == id)
            })
            .map(|e| e.steer_id)
            .collect();

        if matching_ids.is_empty() {
            return Ok(0);
        }

        let count = self.mark_steers_cancelled(&matching_ids, reason)?;
        if let Some(ref ev_store) = self.event_store {
            for id in &matching_ids {
                let mut ev = NewEvent::new(
                    "steer.receipt",
                    format!("steer_cancel:{id}"),
                    serde_json::json!({
                        "steer_id": id,
                        "status": "cancelled",
                        "reason": reason,
                    }),
                );
                ev.turn_id = turn_id.map(str::to_string);
                let _ = ev_store.append(ev);
            }
        }
        Ok(count)
    }

    // ----- Private Helpers -----

    async fn require_chat(&self, chat_id: &str, include_app_owned: bool) -> Result<ChatSpec> {
        let Some(chat) = self.get_chat(chat_id).await? else {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        };
        if !include_app_owned && is_app_owned_chat(&chat) {
            return Err(QwenPawError::NotFound(format!("Chat not found: {chat_id}")));
        }
        Ok(chat)
    }

    fn steer_scope_for(&self, chat: &ChatSpec) -> Option<String> {
        if chat.channel != "console" {
            return None;
        }
        Some(format!(
            "{}:{}:{}:{}",
            self.agent_id, chat.session_id, chat.user_id, chat.channel
        ))
    }

    fn fork_capabilities_for_messages(&self, chat: &ChatSpec) -> Result<BTreeMap<String, bool>> {
        let path = self.transcripts.path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut stmt = conn
            .prepare("SELECT turn_id, status FROM transcript_turns WHERE session_id = ?1")
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let rows = stmt
            .query_map(params![chat.session_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (tid, status) =
                row.map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let settled = matches!(status.as_str(), "completed" | "cancelled");
            let can_steer = self
                .transcripts
                .steers()
                .can_fork_turn(&chat.session_id, &tid)
                .unwrap_or(false);
            map.insert(tid, settled && can_steer);
        }
        Ok(map)
    }

    fn read_turn_fork_status(&self, session_id: &str, turn_id: &str) -> Result<bool> {
        let path = self.transcripts.path();
        if !path.exists() {
            return Ok(false);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut stmt = conn
            .prepare(
                "SELECT turn_seq, status FROM transcript_turns WHERE session_id = ?1 AND turn_id = ?2",
            )
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut rows = stmt
            .query(params![session_id, turn_id])
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let Some(row) = rows
            .next()
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?
        else {
            return Ok(false);
        };
        let turn_seq: i64 = row
            .get(0)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let status: String = row
            .get(1)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        if !matches!(status.as_str(), "completed" | "cancelled") {
            return Ok(false);
        }
        let running_prefix: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM transcript_turns WHERE session_id = ?1 AND status = 'running' AND turn_seq <= ?2",
                params![session_id, turn_seq],
                |r| r.get(0),
            )
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        Ok(running_prefix == 0)
    }

    fn read_session_turns_for_fork(
        &self,
        session_id: &str,
        target_turn_id: Option<&str>,
    ) -> Result<Vec<ForkTurnData>> {
        let path = self.transcripts.path();
        if !path.exists() {
            if target_turn_id.is_some() {
                return Err(QwenPawError::NotFound("Turn not found".to_string()));
            }
            return Ok(Vec::new());
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;

        let cutoff_seq: Option<i64> = if let Some(tid) = target_turn_id {
            let mut stmt = conn
                .prepare(
                    "SELECT turn_seq, status FROM transcript_turns WHERE session_id = ?1 AND turn_id = ?2",
                )
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let mut rows = stmt
                .query(params![session_id, tid])
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let Some(row) = rows
                .next()
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?
            else {
                return Err(QwenPawError::NotFound(format!("Turn not found: {tid}")));
            };
            let seq: i64 = row
                .get(0)
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let status: String = row
                .get(1)
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            if status == "running" {
                return Err(QwenPawError::AgentState(format!(
                    "Turn '{tid}' is still running and cannot be forked"
                )));
            }
            Some(seq)
        } else {
            None
        };

        let mut turns_stmt = conn
            .prepare(
                "SELECT turn_seq, turn_id, status, error_json, replaces_turn_id \
                 FROM transcript_turns WHERE session_id = ?1 ORDER BY turn_seq ASC",
            )
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let turn_rows = turns_stmt
            .query_map(params![session_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;

        let mut turns = Vec::new();
        for item in turn_rows {
            let (turn_seq, turn_id, status, error_json, replaces_turn_id) =
                item.map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            if let Some(max_seq) = cutoff_seq {
                if turn_seq > max_seq {
                    break;
                }
            } else if status == "running" {
                continue;
            }
            let mut msg_stmt = conn
                .prepare(
                    "SELECT payload_json, client_message_id FROM transcript_message_payloads \
                     WHERE session_id = ?1 AND turn_id = ?2 AND superseded_at IS NULL \
                     ORDER BY ordinal ASC",
                )
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let msg_rows = msg_stmt
                .query_map(params![session_id, turn_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
            let mut messages = Vec::new();
            for mrow in msg_rows {
                let (payload_json, client_id) =
                    mrow.map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
                let msg: Message = serde_json::from_str(&payload_json)?;
                messages.push((msg, client_id));
            }
            turns.push(ForkTurnData {
                turn_seq,
                turn_id,
                status,
                error_json,
                replaces_turn_id,
                messages,
            });
        }
        Ok(turns)
    }

    fn lookup_message_position(&self, session_id: &str, message_id: &str) -> Option<(i64, i64)> {
        let path = self.transcripts.path();
        if !path.exists() {
            return None;
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        let _ = conn.busy_timeout(Duration::from_secs(5));
        conn.query_row(
            "SELECT t.turn_seq, m.ordinal \
             FROM transcript_messages m \
             JOIN transcript_turns t ON t.session_id = m.session_id AND t.turn_id = m.turn_id \
             WHERE m.session_id = ?1 AND m.message_id = ?2",
            params![session_id, message_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .ok()
    }

    fn is_turn_running(&self, session_id: &str, turn_id: &str) -> Result<bool> {
        let path = self.transcripts.path();
        if !path.exists() {
            return Ok(false);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut stmt = conn
            .prepare("SELECT status FROM transcript_turns WHERE session_id = ?1 AND turn_id = ?2")
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let mut rows = stmt
            .query(params![session_id, turn_id])
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let Some(row) = rows
            .next()
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?
        else {
            return Ok(false);
        };
        let status: String = row
            .get(0)
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        Ok(status == "running")
    }

    fn mark_steers_cancelled(&self, steer_ids: &[String], reason: Option<&str>) -> Result<usize> {
        let mut conn = Connection::open(self.transcripts.path())
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let tx = conn
            .transaction()
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        let now = Utc::now().to_rfc3339();
        let mut updated = 0usize;
        for id in steer_ids {
            updated += tx
                .execute(
                    "UPDATE steer_entries SET status = 'cancelled', reason = ?1, updated_at = ?2 \
                     WHERE steer_id = ?3 AND status = 'pending'",
                    params![reason, now, id],
                )
                .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        }
        tx.commit()
            .map_err(|e| QwenPawError::Storage(format!("sqlite error: {e}")))?;
        Ok(updated)
    }
}

struct ForkTurnData {
    turn_seq: i64,
    turn_id: String,
    status: String,
    error_json: Option<String>,
    replaces_turn_id: Option<String>,
    messages: Vec<(Message, Option<String>)>,
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn apply_patch_in_file(
    cf: &mut qwenpaw_types::ChatsFile,
    chat_id: &str,
    patch: ChatUpdate,
    expected_name: Option<&str>,
) -> Result<Option<ChatSpec>> {
    if let Some(ref gid) = patch.group_id {
        if !cf.groups.iter().any(|g| &g.id == gid) {
            return Err(QwenPawError::Validation(format!(
                "Unknown chat group: {gid}"
            )));
        }
    }
    let Some(chat) = cf.chats.iter_mut().find(|c| c.id == chat_id) else {
        return Ok(None);
    };
    if let Some(expected) = expected_name {
        if chat.name != expected {
            return Ok(None);
        }
    }
    let only_group_changed =
        patch.name.is_none() && patch.pinned.is_none() && patch.group_id.is_some();
    if let Some(new_name) = patch.name {
        let truncated = truncate_chat_name(&new_name);
        if truncated != chat.name {
            chat.fork_name_root_id = Some(chat.id.clone());
            chat.name = truncated;
        }
    }
    if let Some(pinned) = patch.pinned {
        chat.pinned = pinned;
    }
    if let Some(group_id) = patch.group_id {
        chat.group_id = Some(group_id);
    }
    if !only_group_changed {
        chat.updated_at = Utc::now();
    }
    Ok(Some(chat.clone()))
}

fn is_fixed_source_group(group: &ChatGroup) -> bool {
    matches!(group.kind, ChatGroupKind::Cron | ChatGroupKind::Subagents)
}

fn source_order(group: &ChatGroup) -> u8 {
    match group.kind {
        ChatGroupKind::Cron => 0,
        ChatGroupKind::Subagents => 1,
        _ => 2,
    }
}

fn ordered_groups(groups: &[ChatGroup]) -> Vec<ChatGroup> {
    let mut copy = groups.to_vec();
    copy.sort_by(|a, b| {
        let fixed_a = is_fixed_source_group(a);
        let fixed_b = is_fixed_source_group(b);
        fixed_a.cmp(&fixed_b).then_with(|| {
            if fixed_a {
                source_order(a).cmp(&source_order(b))
            } else {
                (!a.pinned)
                    .cmp(&(!b.pinned))
                    .then_with(|| a.order.cmp(&b.order))
            }
        })
    });
    copy
}

fn fork_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*(?:\([0-9]+\)|（[0-9]+）)$").expect("valid fork regex"))
}

fn strip_fork_suffix(name: &str) -> String {
    fork_suffix_re().replace(name, "").trim_end().to_string()
}

fn parse_fork_suffix(base: &str, candidate: &str) -> Option<u64> {
    let prefix = format!("{base} ");
    let rest = candidate.strip_prefix(&prefix)?;
    if let Some(num) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        return num.parse::<u64>().ok();
    }
    if let Some(num) = rest.strip_prefix('（').and_then(|s| s.strip_suffix('）')) {
        return num.parse::<u64>().ok();
    }
    None
}

fn encode_transcript_cursor(cursor: &TranscriptCursor) -> Result<String> {
    let bytes = serde_json::to_vec(cursor)?;
    Ok(hex::encode(bytes))
}

fn decode_transcript_cursor(raw: &str) -> Result<TranscriptCursor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(QwenPawError::Validation(
            "Invalid history cursor".to_string(),
        ));
    }
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed)
            .map_err(|_| QwenPawError::Validation("Invalid history cursor".to_string()));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| QwenPawError::Validation("Invalid history cursor".to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| QwenPawError::Validation("Invalid history cursor".to_string()))
}

fn validate_steer_content(content: &[Value]) -> Result<()> {
    if content.is_empty() || content.len() > 32 {
        return Err(QwenPawError::Validation("unsupported_content".to_string()));
    }
    let encoded = serde_json::to_vec(content)?;
    if encoded.len() > 16 * 1024 {
        return Err(QwenPawError::Validation("unsupported_content".to_string()));
    }
    for part in content {
        let Some(obj) = part.as_object() else {
            return Err(QwenPawError::Validation("unsupported_content".to_string()));
        };
        let Some(kind) = obj.get("type").and_then(Value::as_str) else {
            return Err(QwenPawError::Validation("unsupported_content".to_string()));
        };
        let field = match kind {
            "text" => "text",
            "image" => "image_url",
            "audio" => "data",
            "video" => "video_url",
            "file" => "file_url",
            _ => return Err(QwenPawError::Validation("unsupported_content".to_string())),
        };
        let valid = obj
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !valid {
            return Err(QwenPawError::Validation("unsupported_content".to_string()));
        }
    }
    Ok(())
}

fn normalize_dir_compare_key(path: &Path) -> String {
    let raw = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        raw.to_ascii_lowercase()
    } else {
        raw
    }
}

fn build_project_dirs_view(
    chat: &ChatSpec,
    workspace_dir: &Path,
    agent_config: Option<&AgentProfileConfig>,
) -> ProjectDirsView {
    let agent_project_dir = agent_config.and_then(|c| c.project_dir.clone());
    let ws_canon = normalize_resolved_path(
        fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf()),
    );
    let ws_key = normalize_dir_compare_key(&ws_canon);

    let session_entries = read_session_project_dir_entries(&chat.meta);
    let (raw_entries, source) = if let Some(entries) = session_entries {
        (entries, "session".to_string())
    } else if let Some(cfg) = agent_config {
        let agent_entries = read_agent_project_dir_entries(cfg);
        if agent_entries.is_empty() {
            (Vec::new(), "workspace_fallback".to_string())
        } else {
            (agent_entries, "agent".to_string())
        }
    } else {
        (Vec::new(), "workspace_fallback".to_string())
    };

    let resolved: Vec<(PathBuf, Option<String>, bool)> = raw_entries
        .into_iter()
        .take(MAX_PROJECT_DIRS)
        .map(|entry| {
            let p = PathBuf::from(&entry.path);
            let exists = p.is_dir();
            let norm = if exists {
                normalize_resolved_path(fs::canonicalize(&p).unwrap_or(p))
            } else {
                p
            };
            (norm, entry.label, exists)
        })
        .collect();

    let mut bindings = Vec::with_capacity(resolved.len());
    for (idx, (path, label, exists)) in resolved.iter().enumerate() {
        let mut nested_with: Option<String> = None;
        for (anc_idx, (anc_path, _, _)) in resolved.iter().enumerate() {
            if anc_idx == idx {
                continue;
            }
            if path.starts_with(anc_path) && path != anc_path {
                let candidate = anc_path.to_string_lossy().into_owned();
                if nested_with
                    .as_ref()
                    .is_none_or(|cur| candidate.len() > cur.len())
                {
                    nested_with = Some(candidate);
                }
            }
        }
        let is_workspace = normalize_dir_compare_key(path) == ws_key;
        bindings.push(ProjectDirBinding {
            path: path.to_string_lossy().into_owned(),
            label: label.clone(),
            exists: *exists,
            nested_with,
            is_workspace,
        });
    }

    ProjectDirsView {
        project_dirs: bindings,
        source,
        agent_project_dir,
    }
}

fn read_session_project_dir_entries(
    meta: &BTreeMap<String, Value>,
) -> Option<Vec<ProjectDirInput>> {
    let rt = meta.get("runtime_context")?.as_object()?;
    if let Some(arr) = rt.get("project_dirs").and_then(Value::as_array) {
        let mut out = Vec::new();
        for item in arr {
            if let Some(parsed) = parse_project_dir_value(item) {
                out.push(parsed);
            }
        }
        return Some(out);
    }
    if let Some(legacy) = rt.get("project_dir").and_then(Value::as_str) {
        let t = legacy.trim();
        if !t.is_empty() {
            return Some(vec![ProjectDirInput {
                path: t.to_string(),
                label: None,
            }]);
        }
    }
    None
}

fn read_agent_project_dir_entries(cfg: &AgentProfileConfig) -> Vec<ProjectDirInput> {
    if !cfg.project_dirs.is_empty() {
        return cfg
            .project_dirs
            .iter()
            .filter_map(|m| {
                parse_project_dir_value(&Value::Object(
                    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                ))
            })
            .collect();
    }
    if let Some(ref primary) = cfg.project_dir {
        let t = primary.trim();
        if !t.is_empty() {
            return vec![ProjectDirInput {
                path: t.to_string(),
                label: None,
            }];
        }
    }
    Vec::new()
}

fn parse_project_dir_value(val: &Value) -> Option<ProjectDirInput> {
    match val {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| ProjectDirInput {
                path: t.to_string(),
                label: None,
            })
        }
        Value::Object(map) => {
            let path = map.get("path").and_then(Value::as_str)?.trim();
            if path.is_empty() {
                return None;
            }
            let label = map
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(MAX_PROJECT_DIR_LABEL_LENGTH).collect());
            Some(ProjectDirInput {
                path: path.to_string(),
                label,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use qwenpaw_providers::{
        ChatResponse, ChatStream, FinishReason, ModelThinkingControl, StreamEvent,
    };
    use qwenpaw_storage::ConversationEventStore;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("qwenpaw_chat_svc_test_{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MockTitleModel {
        reply: String,
        delay_ms: u64,
    }

    #[async_trait]
    impl ChatModel for MockTitleModel {
        fn model_id(&self) -> &str {
            "mock-title-model"
        }

        fn provider_id(&self) -> &str {
            "mock"
        }

        fn context_window(&self) -> u32 {
            8192
        }

        async fn complete(&self, _req: ChatRequest) -> Result<ChatResponse> {
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            Ok(ChatResponse {
                model: self.model_id().to_string(),
                content: self.reply.clone(),
                finish_reason: FinishReason::Stop,
                ..ChatResponse::default()
            })
        }

        async fn stream(&self, _req: ChatRequest) -> Result<ChatStream> {
            let chunk = StreamEvent::TextDelta(self.reply.clone());
            Ok(Box::pin(futures_util::stream::iter(vec![
                Ok(chunk),
                Ok(StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                }),
            ])))
        }
    }

    fn make_service(dir: &Path) -> ChatService {
        let repo = Arc::new(JsonChatRepository::new(dir.join("chats.json")));
        let transcripts = Arc::new(TranscriptStore::open(dir.join("transcript.db")).unwrap());
        let token_usage = Arc::new(TokenUsageManager::new(dir.join("token_usage.json")));
        let event_store = Arc::new(ConversationEventStore::open(dir.join("events.db")).unwrap());
        ChatService::new(repo, transcripts, token_usage)
            .with_event_store(event_store)
            .with_agent_id("default")
            .with_workspace_dir(dir)
    }

    #[tokio::test]
    async fn create_chat_generates_fresh_uuid_and_default_group() {
        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());

        let mut req = ChatSpec::new("console:parity-user", "parity-user");
        req.id = "chat-parity-001".to_string();
        req.storage_id = "chat-parity-001".to_string();
        req.name = "Parity Test Chat".to_string();

        let created = svc.create_chat(req).await.unwrap();
        assert_ne!(created.id, "chat-parity-001");
        assert_ne!(created.storage_id, "chat-parity-001");
        assert_eq!(created.id, created.storage_id);
        assert_eq!(created.group_id.as_deref(), Some("default"));
        assert!(svc.get_chat("chat-parity-001").await.unwrap().is_none());
        assert!(svc.get_chat(&created.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn list_patch_archive_unarchive_and_batch_archive_work() {
        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());

        let c1 = svc
            .create_chat(ChatSpec::new("sess-1", "u1"))
            .await
            .unwrap();
        let c2 = svc
            .create_chat(ChatSpec::new("sess-2", "u1"))
            .await
            .unwrap();

        let patched = svc
            .patch_chat(
                &c1.id,
                ChatUpdate {
                    name: Some("Renamed Chat".into()),
                    pinned: Some(true),
                    group_id: None,
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(patched.name, "Renamed Chat");
        assert!(patched.pinned);

        // CAS mismatch leaves name intact; matching name updates.
        assert!(svc
            .patch_chat_if_name_matches(
                &c1.id,
                "Wrong Name",
                ChatUpdate {
                    name: Some("Clobber".into()),
                    ..ChatUpdate::default()
                },
            )
            .await
            .unwrap()
            .is_none());
        let cas_ok = svc
            .patch_chat_if_name_matches(
                &c1.id,
                "Renamed Chat",
                ChatUpdate {
                    name: Some("CAS Renamed".into()),
                    ..ChatUpdate::default()
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cas_ok.name, "CAS Renamed");

        // Archive idempotency + running protection.
        assert!(svc.archive_chat(&c1.id, Some("running")).await.is_err());
        let arch1 = svc
            .archive_chat(&c1.id, Some("idle"))
            .await
            .unwrap()
            .unwrap();
        assert!(arch1.archived());
        let arch2 = svc.archive_chat(&c1.id, None).await.unwrap().unwrap();
        assert_eq!(arch1.archived_at, arch2.archived_at);

        let mut live = HashMap::new();
        live.insert(c2.id.clone(), "running".to_string());
        let batch = svc
            .batch_archive_chats(
                &[c1.id.clone(), c2.id.clone(), "missing".to_string()],
                Some(&live),
            )
            .await
            .unwrap();
        assert_eq!(batch.succeeded, vec![c1.id.clone()]);
        assert_eq!(batch.failed.len(), 2);
        assert_eq!(batch.failed[0].reason, BatchFailureReason::InProgress);
        assert_eq!(batch.failed[1].reason, BatchFailureReason::NotFound);

        let unarch = svc.unarchive_chat(&c1.id).await.unwrap().unwrap();
        assert!(!unarch.archived());
    }

    #[tokio::test]
    async fn chat_groups_crud_and_ordering_rules() {
        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());

        let initial = svc.list_groups().await.unwrap();
        assert_eq!(
            initial.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
            vec!["default", "cron", "subagents"]
        );

        let g = svc.create_group("Work").await.unwrap();
        let updated = svc
            .update_group(
                &g.id,
                ChatGroupUpdate {
                    name: Some("Pinned Work".into()),
                    pinned: Some(true),
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(updated.pinned);
        assert_eq!(updated.name, "Pinned Work");

        // Fixed source groups cannot be updated or deleted or moved ahead of custom groups.
        assert!(svc
            .update_group(
                "cron",
                ChatGroupUpdate {
                    name: Some("X".into()),
                    pinned: None,
                },
            )
            .await
            .is_err());
        assert!(svc.delete_group("default").await.is_err());
        assert!(svc
            .reorder_groups(&[
                "cron".into(),
                "default".into(),
                g.id.clone(),
                "subagents".into(),
            ])
            .await
            .is_err());

        let reordered = svc
            .reorder_groups(&[
                g.id.clone(),
                "default".into(),
                "cron".into(),
                "subagents".into(),
            ])
            .await
            .unwrap();
        assert_eq!(reordered[0].id, g.id);

        let chat = svc.create_chat(ChatSpec::new("s-grp", "u1")).await.unwrap();
        assert_eq!(
            svc.assign_group(std::slice::from_ref(&chat.id), Some(&g.id))
                .await
                .unwrap(),
            1
        );
        assert!(svc.delete_group(&g.id).await.unwrap());
        let rehomed = svc.get_chat(&chat.id).await.unwrap().unwrap();
        assert_eq!(rehomed.group_id.as_deref(), Some("default"));
    }

    #[tokio::test]
    async fn history_paging_fork_and_steer_round_trip() {
        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());

        let chat = svc
            .create_chat(ChatSpec::new("sess-hist", "u1"))
            .await
            .unwrap();
        svc.transcripts
            .ensure_session(
                &chat.session_id,
                &chat.storage_id,
                &chat.user_id,
                &chat.channel,
            )
            .unwrap();

        svc.transcripts
            .begin_turn(&chat.session_id, "turn-1", None)
            .unwrap();
        svc.transcripts
            .append_message(
                &chat.session_id,
                "turn-1",
                &Message::user("first question"),
                Some("cm-1"),
            )
            .unwrap();
        svc.transcripts
            .append_message(
                &chat.session_id,
                "turn-1",
                &Message::assistant("first answer"),
                None,
            )
            .unwrap();
        svc.transcripts
            .finish_turn(&chat.session_id, "turn-1", TurnStatus::Completed, None)
            .unwrap();

        svc.transcripts
            .begin_turn(&chat.session_id, "turn-2", None)
            .unwrap();
        svc.transcripts
            .append_message(
                &chat.session_id,
                "turn-2",
                &Message::user("second question"),
                Some("cm-2"),
            )
            .unwrap();
        svc.transcripts
            .append_message(
                &chat.session_id,
                "turn-2",
                &Message::assistant("second answer"),
                None,
            )
            .unwrap();
        svc.transcripts
            .finish_turn(&chat.session_id, "turn-2", TurnStatus::Completed, None)
            .unwrap();

        let page1 = svc
            .get_chat_messages(&chat.id, None, 2, None, false)
            .await
            .unwrap();
        assert_eq!(page1.messages.len(), 2);
        assert!(page1.has_more);
        assert_eq!(page1.messages[0].text_content(), "second question");

        let page2 = svc
            .get_chat_messages(&chat.id, page1.next_before.as_deref(), 2, None, false)
            .await
            .unwrap();
        assert_eq!(page2.messages.len(), 2);
        assert!(!page2.has_more);
        assert_eq!(page2.messages[0].text_content(), "first question");

        let user_nav = svc
            .get_chat_user_messages(&chat.id, None, 10, false)
            .await
            .unwrap();
        assert_eq!(user_nav.total, 2);
        assert_eq!(user_nav.items.len(), 2);

        // Fork at turn-1: child gets only turn-1 messages and incremented name.
        let forked = svc.fork_chat(&chat.id, Some("turn-1")).await.unwrap();
        assert_eq!(forked.parent_chat_id.as_deref(), Some(chat.id.as_str()));
        assert_eq!(forked.fork_turn_id.as_deref(), Some("turn-1"));
        assert_eq!(forked.name, "New Chat (1)");
        let forked_hist = svc
            .get_chat_history(&forked.id, true, None, false)
            .await
            .unwrap();
        assert_eq!(forked_hist.messages.len(), 2);

        // Steer lifecycle on an active turn-3.
        svc.transcripts
            .begin_turn(&chat.session_id, "turn-3", None)
            .unwrap();
        let entry = svc
            .accept_steer(
                &chat.id,
                "turn-3",
                "steer-c1",
                vec![serde_json::json!({"type": "text", "text": "focus on tests"})],
                Some("turn-3"),
            )
            .await
            .unwrap();
        assert_eq!(entry.status, SteerStatus::Pending);
        let idemp = svc
            .accept_steer(
                &chat.id,
                "turn-3",
                "steer-c1",
                vec![serde_json::json!({"type": "text", "text": "focus on tests"})],
                Some("turn-3"),
            )
            .await
            .unwrap();
        assert_eq!(idemp.steer_id, entry.steer_id);

        let steer_view = svc
            .get_steer(&chat.id, Some("turn-3"), Some("turn-3"))
            .await
            .unwrap();
        assert!(steer_view.can_steer);
        assert_eq!(steer_view.receipts.len(), 1);

        let cancelled = svc
            .cancel_steer(
                &chat.id,
                Some("steer-c1"),
                Some("turn-3"),
                Some("user_cancelled"),
            )
            .await
            .unwrap();
        assert_eq!(cancelled, 1);
    }

    #[tokio::test]
    async fn thinking_view_matches_golden_shape_and_resolves_preferences() {
        let pm = ProviderManager::in_memory();
        pm.activate_model(qwenpaw_providers::ModelSlotConfig::new(
            "kilo",
            "kilo-auto/free",
        ))
        .unwrap();
        let ws_path = std::env::temp_dir().join("qwenpaw_ws_thinking_test");
        let cfg = AgentProfileConfig::new(
            "default",
            "Default Agent",
            ws_path.to_string_lossy().into_owned(),
        );

        let view = thinking_view(&cfg, &pm, None, None, None);
        assert!(!view.decision_model_configured);
        assert_eq!(view.model_source, "global");
        assert_eq!(view.model.as_deref(), Some("kilo-auto/free"));
        assert_eq!(view.model_name.as_deref(), Some("Kilo Auto (Free Router)"));
        assert_eq!(view.provider_id.as_deref(), Some("kilo"));
        assert_eq!(view.model_key, "kilo:kilo-auto/free");
        assert_eq!(view.effective_max_input_length, Some(256_000));
        assert_eq!(view.source, "model");
        assert_eq!(view.reason, None);

        let effort_ctrl = ModelThinkingControl {
            kind: "effort".to_string(),
            efforts: vec!["low".into(), "high".into()],
            supports_off: true,
            ..default_model_thinking_control()
        };
        let (eff, reason) = resolve_thinking_preference(
            &ThinkingControl {
                level: ThinkingLevel::Medium,
                budget_tokens: None,
            },
            &effort_ctrl,
        );
        assert!(matches!(
            eff.level,
            ThinkingLevel::Low | ThinkingLevel::High
        ));
        assert_eq!(reason.as_deref(), Some("adapted"));
    }

    #[tokio::test]
    async fn auto_title_generator_strips_reasoning_caps_500_chars_and_handles_proactive() {
        assert_eq!(
            clean_generated_title("<think>internal thoughts</think>\n\"Build Rust Runtime!\""),
            "Build Rust Runtime"
        );
        assert_eq!(
            clean_generated_title(
                "<analysis>step 1</analysis><reasoning>step 2</reasoning>Fix bug?"
            ),
            "Fix bug"
        );
        assert_eq!(clean_generated_title("<thinking>unclosed"), "");

        let long_msg = "a".repeat(800);
        assert_eq!(
            AutoTitleGenerator::truncate_input(&long_msg)
                .chars()
                .count(),
            MAX_TITLE_INPUT_CHARS
        );

        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());
        let chat = svc
            .create_chat(ChatSpec::new("s-title", "u1"))
            .await
            .unwrap();
        let model = MockTitleModel {
            reply: "<reasoning>hmm</reasoning>\nRust Parity Tests.".into(),
            delay_ms: 0,
        };
        let cfg = AutoTitleConfig::default();

        let updated = AutoTitleGenerator::generate_and_update_title(
            &svc,
            &chat.id,
            "Write parity tests for Rust",
            "New Chat",
            Some(&model),
            &cfg,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(updated.name, "Rust Parity Tests");

        // Proactive chat gets fixed title without hitting the model.
        let proactive_chat = svc
            .create_chat(ChatSpec::new("s-proactive", "u1"))
            .await
            .unwrap();
        let pro_updated = AutoTitleGenerator::generate_and_update_title(
            &svc,
            &proactive_chat.id,
            "[Agent proactive_helper requesting] check alerts",
            "New Chat",
            None,
            &cfg,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(pro_updated.name, PROACTIVE_CHAT_TITLE);
    }

    #[tokio::test]
    async fn project_dirs_bind_list_and_clear() {
        let tmp = TestTempDir::new();
        let svc = make_service(tmp.path());
        let proj = tmp.path().join("project_a");
        let nested = proj.join("sub");
        fs::create_dir_all(&nested).unwrap();

        let chat = svc
            .create_chat(ChatSpec::new("s-proj", "u1"))
            .await
            .unwrap();
        let bound = svc
            .bind_project_dirs(
                &chat.id,
                tmp.path(),
                None,
                vec![
                    ProjectDirInput {
                        path: proj.to_string_lossy().into_owned(),
                        label: Some("Primary".into()),
                    },
                    ProjectDirInput {
                        path: nested.to_string_lossy().into_owned(),
                        label: None,
                    },
                ],
            )
            .await
            .unwrap();
        assert_eq!(bound.source, "session");
        assert_eq!(bound.project_dirs.len(), 2);
        assert!(bound.project_dirs[1].nested_with.is_some());

        let cleared = svc
            .clear_project_dirs(&chat.id, tmp.path(), None)
            .await
            .unwrap();
        assert_eq!(cleared.source, "workspace_fallback");
        assert!(cleared.project_dirs.is_empty());
    }

    #[tokio::test]
    async fn resolve_chat_prefers_exact_id_and_skips_app_owned() {
        let tmp = TestTempDir::new();
        let ws_default = tmp.path().join("default");
        let ws_other = tmp.path().join("other");
        let svc_default = make_service(&ws_default);
        let svc_other = make_service(&ws_other).with_agent_id("other");

        let chat_a = svc_default
            .create_chat(ChatSpec::new("shared-sess", "u1"))
            .await
            .unwrap();
        let mut app_owned = ChatSpec::new("app-sess", "u1");
        app_owned
            .meta
            .insert("pawapp".into(), serde_json::json!({"app_id": "app1"}));
        let app_chat = svc_other.create_chat(app_owned).await.unwrap();

        let mut cfg = Config::default();
        cfg.agents.profiles.insert(
            "default".into(),
            qwenpaw_config::AgentProfileRef {
                id: "default".into(),
                workspace_dir: ws_default.to_string_lossy().into_owned(),
                enabled: true,
                pinned: false,
            },
        );
        cfg.agents.profiles.insert(
            "other".into(),
            qwenpaw_config::AgentProfileRef {
                id: "other".into(),
                workspace_dir: ws_other.to_string_lossy().into_owned(),
                enabled: true,
                pinned: false,
            },
        );

        let by_id = resolve_chat_in_config(&cfg, &chat_a.id, Some("other"))
            .await
            .unwrap();
        assert_eq!(by_id.agent_id, "default");

        let by_alias = resolve_chat_in_config(&cfg, "shared-sess", Some("default"))
            .await
            .unwrap();
        assert_eq!(by_alias.chat.id, chat_a.id);

        assert!(resolve_chat_in_config(&cfg, &app_chat.id, Some("other"))
            .await
            .is_err());
    }
}
