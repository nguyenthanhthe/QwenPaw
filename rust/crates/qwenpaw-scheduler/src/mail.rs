//! Mail access control (per-agent whitelist/blacklist/pending/approved-replay),
//! deterministic push rule matching, MIME header/body preview extraction, and
//! configurable IMAP polling/monitor service.
//!
//! Mirrors `src/qwenpaw/app/mail/{mail_access_control,monitor}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use qwenpaw_security::SecretStore;
use qwenpaw_storage::io::{with_file_lock, write_json_atomic};
use qwenpaw_storage::InboxStore;
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::html_to_markdown;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::cron_manager::JobDispatcher;

/// Inbox source ID emitted by the mail monitor.
pub const MAIL_SOURCE_ID: &str = "_mail_monitor";
/// Maximum characters retained in extracted body previews.
pub const BODY_PREVIEW_MAX_CHARS: usize = 2_000;
/// Maximum pending sender rows per agent ACL.
pub const MAX_PENDING_ENTRIES: usize = 500;
/// Default IMAP IDLE re-issue timeout in seconds (25 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECONDS: u64 = 25 * 60;

const WAKE_PROMPT_TEMPLATE: &str = "\
A new email has arrived (sender: {sender}, subject: {subject}, date: {date}, uid: {uid}, folder: {folder}).\n\
[Processing Workflow]\n\
1. Before deciding on any action, you must first use read_file to read MAIL_TRIAGE.md (the triage tree) and CONTACTS.md (the contact list) from the workspace.\n\
2. Match the new email against the triage tree's Matching Criteria from top to bottom. When a rule matches, execute its Prerequisite Toolchain followed by its Final Action. For compound scenarios, follow the combination rules.\n\
3. If no rule matches or confidence is low, use Category F and enter F1 Exploration Mode:\n\
   a) First call activate_f1_exploration_mode to enable step-by-step approval.\n\
   b) Adopt the recipient's perspective to analyze the email's intent and how the user would handle it, then proceed step by step. Before each tool call, state the reason in one sentence.\n\
   c) In this mode, every email operation tool call (reply, forward, move, mark, and so on) automatically requests user approval:\n\
      - If the user approves, the tool executes normally.\n\
      - If the user denies, the tool is blocked and returns the denial details; reconsider and try a different approach.\n\
   d) After 3 consecutive denials, or if no viable solution exists, explain the situation in the final response and ask the user for guidance.\n\
4. After F1 exploration finishes, whether successful or not, review the entire toolchain trace:\n\
   a) Summarize the general handling procedure for this type of email (Matching Criteria + Prerequisite Toolchain + Final Action).\n\
   b) Following the editing rules, append a new leaf to the appropriate top-level category in MAIL_TRIAGE.md.\n\
   c) Use this Source field format: F1 Exploration + YYYY-MM-DD.\n\
5. If you replied to the email, update the contact list in CONTACTS.md based on this correspondence.\n\
6. Before finishing, review the combinations you formed and the actions you executed. Verify that every leaf in each applicable combination was fully executed.";

/// Mail push processing mode matching `AgentMailPushConfig.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailPushMode {
    #[default]
    Off,
    RulesOnly,
    RulesThenAgent,
    AgentAll,
}

impl MailPushMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RulesOnly => "rules_only",
            Self::RulesThenAgent => "rules_then_agent",
            Self::AgentAll => "agent_all",
        }
    }
}

/// Sender access-control verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailAccessDecision {
    Allow,
    Deny,
    Pending,
    Unknown,
}

/// One deterministic mail push rule (`AgentMailPushRule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAccessRule {
    /// `"from"`, `"subject"`, `"content"`, or `"keyword"`.
    #[serde(default = "default_keyword_field")]
    pub field: String,
    pub contains: String,
    /// `"mark_read"`, `"move"`, `"notify"`, or `"wake_agent"`.
    #[serde(default = "default_notify_action")]
    pub action: String,
    #[serde(default)]
    pub param: String,
}

fn default_keyword_field() -> String {
    "keyword".to_string()
}

fn default_notify_action() -> String {
    "notify".to_string()
}

/// Complete mail push & ACL evaluation policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailAccessPolicy {
    #[serde(default)]
    pub mode: MailPushMode,
    #[serde(default)]
    pub rules: Vec<MailAccessRule>,
    #[serde(default)]
    pub acl_enabled: bool,
}

/// Per-address metadata stored in whitelist/blacklist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailUserInfo {
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub display_name: String,
}

/// One blocked/pending email snapshot inside [`MailPendingEntry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailPendingMessage {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body_preview: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub uid: u64,
    #[serde(default)]
    pub date: String,
}

/// Pending or approved-replay sender record matching `MailPendingEntry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailPendingEntry {
    pub sender_address: String,
    pub agent_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body_preview: String,
    #[serde(default)]
    pub timestamp: f64,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub uid: u64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub messages: Vec<MailPendingMessage>,
}

impl MailPendingEntry {
    /// Record one message deduplicated by UID (or `(subject, date, body_preview)` when UID == 0).
    pub fn append_message(&mut self, msg: MailPendingMessage) -> bool {
        if msg.uid != 0 && self.messages.iter().any(|m| m.uid == msg.uid) {
            return false;
        }
        if msg.uid == 0
            && self.messages.iter().any(|m| {
                m.subject == msg.subject && m.date == msg.date && m.body_preview == msg.body_preview
            })
        {
            return false;
        }
        self.messages.push(MailPendingMessage {
            display_name: msg.display_name.chars().take(200).collect(),
            subject: msg.subject.chars().take(200).collect(),
            body_preview: msg.body_preview.chars().take(500).collect(),
            timestamp: if msg.timestamp > 0.0 {
                msg.timestamp
            } else {
                unix_now_secs()
            },
            uid: msg.uid,
            date: msg.date,
        });
        true
    }
}

/// Per-agent mail ACL snapshot (`mail_access_control.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentMailAcl {
    #[serde(default)]
    pub whitelist: BTreeMap<String, MailUserInfo>,
    #[serde(default)]
    pub blacklist: BTreeMap<String, MailUserInfo>,
    #[serde(default)]
    pub pending: Vec<MailPendingEntry>,
    #[serde(default)]
    pub approved_replay: Vec<MailPendingEntry>,
}

/// Validate a plain email address or domain wildcard (`*@example.com`).
pub fn validate_acl_address(address: &str) -> Result<String> {
    static DOMAIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static EMAIL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let domain_re = DOMAIN_RE.get_or_init(|| {
        Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$").ok()
    });
    let email_re = EMAIL_RE.get_or_init(|| Regex::new(r"^[^@\s]+@[^@\s]+\.[^@\s]+$").ok());

    let normalized = address.trim().to_lowercase();
    if let Some(domain) = normalized.strip_prefix("*@") {
        if domain_re.as_ref().is_some_and(|re| re.is_match(domain)) {
            return Ok(normalized);
        }
        return Err(QwenPawError::Validation(format!(
            "Invalid domain wildcard address: {address}"
        )));
    }
    if email_re.as_ref().is_some_and(|re| re.is_match(&normalized)) {
        return Ok(normalized);
    }
    Err(QwenPawError::Validation(format!(
        "Invalid email address: {address}"
    )))
}

/// Case-insensitive substring match for one [`MailAccessRule`].
///
/// Mirrors `src/qwenpaw/app/mail/monitor.py:rule_matches`.
pub fn rule_matches(rule: &MailAccessRule, sender: &str, subject: &str, body: &str) -> bool {
    let needle = rule.contains.trim().to_lowercase();
    if needle.is_empty() {
        return false;
    }
    let sender_l = sender.to_lowercase();
    let subject_l = subject.to_lowercase();
    let body_l = body.to_lowercase();
    match rule.field.as_str() {
        "from" => sender_l.contains(&needle),
        "subject" | "content" => subject_l.contains(&needle) || body_l.contains(&needle),
        _ => sender_l.contains(&needle) || subject_l.contains(&needle) || body_l.contains(&needle),
    }
}

/// Return all matching rules in configured order.
pub fn match_rules(
    rules: &[MailAccessRule],
    sender: &str,
    subject: &str,
    body: &str,
) -> Vec<MailAccessRule> {
    rules
        .iter()
        .filter(|r| rule_matches(r, sender, subject, body))
        .cloned()
        .collect()
}

/// Decide whether a new email should wake the agent for `mode` and `matched` rules.
///
/// Mirrors `src/qwenpaw/app/mail/monitor.py:should_wake_agent`.
pub fn should_wake_agent(mode: MailPushMode, matched: &[MailAccessRule]) -> bool {
    match mode {
        MailPushMode::AgentAll => true,
        MailPushMode::RulesThenAgent => {
            matched.iter().any(|r| r.action == "wake_agent") || matched.is_empty()
        }
        MailPushMode::RulesOnly | MailPushMode::Off => false,
    }
}

/// Render the agent wake-up prompt for one incoming email.
///
/// Mirrors `src/qwenpaw/app/mail/monitor.py:build_wake_prompt`.
pub fn build_wake_prompt(
    sender: &str,
    subject: &str,
    date: &str,
    uid: u64,
    folder: &str,
    param: &str,
) -> String {
    let sender_val = if sender.is_empty() {
        "(unknown)"
    } else {
        sender
    };
    let subject_val = if subject.is_empty() {
        "(no subject)"
    } else {
        subject
    };
    let date_val = if date.is_empty() { "(unknown)" } else { date };
    let folder_val = if folder.is_empty() { "INBOX" } else { folder };

    let mut prompt = WAKE_PROMPT_TEMPLATE
        .replace("{sender}", sender_val)
        .replace("{subject}", subject_val)
        .replace("{date}", date_val)
        .replace("{uid}", &uid.to_string())
        .replace("{folder}", folder_val);

    let extra = param.trim();
    if !extra.is_empty() {
        prompt.push_str(&format!("\nAdditional rule instruction: {extra}."));
    }
    prompt
}

/// Resolve IMAP IDLE timeout for a domain/provider matching `monitor.py:resolve_idle_timeout`.
pub fn resolve_idle_timeout(domain: &str, provider: &str) -> u64 {
    if provider.trim().eq_ignore_ascii_case("tencent_exmail") {
        return 120;
    }
    match domain.trim().to_lowercase().as_str() {
        "qq.com" | "foxmail.com" | "exmail.qq.com" => 120,
        _ => DEFAULT_IDLE_TIMEOUT_SECONDS,
    }
}

/// Thread-safe persistent mail access control store matching `/api/mail-access-control/*`.
#[derive(Debug, Clone)]
pub struct MailAccessControl {
    path: PathBuf,
    data: Arc<RwLock<BTreeMap<String, AgentMailAcl>>>,
}

impl MailAccessControl {
    /// Load or initialize a persistent ACL store at `path` (e.g. `<working_dir>/mail_access_control.json`).
    pub fn new(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let initial = if path.is_file() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str::<BTreeMap<String, AgentMailAcl>>(&raw).ok())
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            data: Arc::new(RwLock::new(initial)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist_locked(&self, map: &BTreeMap<String, AgentMailAcl>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        with_file_lock(&self.path, || write_json_atomic(&self.path, map))
    }

    /// Evaluate whether `sender_email` is allowed, denied, pending, or unknown for `agent_id`.
    pub fn check_sender(&self, agent_id: &str, sender_email: &str) -> MailAccessDecision {
        let Ok(guard) = self.data.read() else {
            return MailAccessDecision::Unknown;
        };
        let Some(acl) = guard.get(agent_id) else {
            return MailAccessDecision::Unknown;
        };
        let sender_l = sender_email.trim().to_lowercase();
        if acl.whitelist.contains_key(&sender_l) {
            return MailAccessDecision::Allow;
        }
        if acl.blacklist.contains_key(&sender_l) {
            return MailAccessDecision::Deny;
        }
        if let Some((_, domain)) = sender_l.rsplit_once('@') {
            let wildcard = format!("*@{domain}");
            if acl.whitelist.contains_key(&wildcard) {
                return MailAccessDecision::Allow;
            }
            if acl.blacklist.contains_key(&wildcard) {
                return MailAccessDecision::Deny;
            }
        }
        if acl.pending.iter().any(|p| p.sender_address == sender_l) {
            return MailAccessDecision::Pending;
        }
        MailAccessDecision::Unknown
    }

    pub fn get_acl(&self, agent_id: &str) -> AgentMailAcl {
        self.data
            .read()
            .ok()
            .and_then(|g| g.get(agent_id).cloned())
            .unwrap_or_default()
    }

    pub fn get_all_acls(&self) -> BTreeMap<String, AgentMailAcl> {
        self.data.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Add an exact address or `*@domain` wildcard to `agent_id`'s whitelist.
    pub fn add_to_whitelist(
        &self,
        agent_id: &str,
        address: &str,
        remark: &str,
        display_name: &str,
    ) -> Result<()> {
        let norm = validate_acl_address(address)?;
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        let acl = guard.entry(agent_id.to_string()).or_default();
        let prev = acl.whitelist.get(&norm).cloned().unwrap_or_default();
        acl.whitelist.insert(
            norm.clone(),
            MailUserInfo {
                remark: if remark.is_empty() {
                    prev.remark
                } else {
                    remark.to_string()
                },
                display_name: if display_name.is_empty() {
                    prev.display_name
                } else {
                    display_name.to_string()
                },
            },
        );
        acl.blacklist.remove(&norm);
        acl.pending.retain(|p| p.sender_address != norm);
        self.persist_locked(&guard)
    }

    pub fn remove_from_whitelist(&self, agent_id: &str, address: &str) -> Result<()> {
        let norm = address.trim().to_lowercase();
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        if let Some(acl) = guard.get_mut(agent_id) {
            acl.whitelist.remove(&norm);
        }
        self.persist_locked(&guard)
    }

    /// Add an exact address or `*@domain` wildcard to `agent_id`'s blacklist.
    pub fn add_to_blacklist(
        &self,
        agent_id: &str,
        address: &str,
        remark: &str,
        display_name: &str,
    ) -> Result<()> {
        let norm = validate_acl_address(address)?;
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        let acl = guard.entry(agent_id.to_string()).or_default();
        let prev = acl.blacklist.get(&norm).cloned().unwrap_or_default();
        acl.blacklist.insert(
            norm.clone(),
            MailUserInfo {
                remark: if remark.is_empty() {
                    prev.remark
                } else {
                    remark.to_string()
                },
                display_name: if display_name.is_empty() {
                    prev.display_name
                } else {
                    display_name.to_string()
                },
            },
        );
        acl.whitelist.remove(&norm);
        acl.pending.retain(|p| p.sender_address != norm);
        acl.approved_replay.retain(|p| p.sender_address != norm);
        self.persist_locked(&guard)
    }

    pub fn remove_from_blacklist(&self, agent_id: &str, address: &str) -> Result<()> {
        let norm = address.trim().to_lowercase();
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        if let Some(acl) = guard.get_mut(agent_id) {
            acl.blacklist.remove(&norm);
        }
        self.persist_locked(&guard)
    }

    /// Queue an unknown sender's message in `pending` for human approval.
    pub fn record_pending(&self, agent_id: &str, preview: &MailMessagePreview) -> Result<()> {
        let sender_l = preview.sender_address.trim().to_lowercase();
        if sender_l.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        let acl = guard.entry(agent_id.to_string()).or_default();
        let msg = MailPendingMessage {
            display_name: preview.display_name.clone(),
            subject: preview.subject.clone(),
            body_preview: preview.body_preview.clone(),
            timestamp: unix_now_secs(),
            uid: preview.uid,
            date: preview.date.clone(),
        };
        if let Some(existing) = acl
            .pending
            .iter_mut()
            .find(|p| p.sender_address == sender_l)
        {
            existing.append_message(msg);
        } else {
            let mut entry = MailPendingEntry {
                sender_address: sender_l,
                agent_id: agent_id.to_string(),
                display_name: preview.display_name.chars().take(200).collect(),
                subject: preview.subject.chars().take(200).collect(),
                body_preview: preview.body_preview.chars().take(500).collect(),
                timestamp: unix_now_secs(),
                remark: String::new(),
                uid: preview.uid,
                date: preview.date.clone(),
                messages: Vec::new(),
            };
            entry.append_message(msg);
            acl.pending.push(entry);
            if acl.pending.len() > MAX_PENDING_ENTRIES {
                let overflow = acl.pending.len() - MAX_PENDING_ENTRIES;
                acl.pending.drain(0..overflow);
            }
        }
        self.persist_locked(&guard)
    }

    /// Approve a pending sender: adds to whitelist and transfers queued messages to `approved_replay`.
    pub fn approve_pending(&self, agent_id: &str, sender: &str, remark: &str) -> Result<bool> {
        let norm = validate_acl_address(sender)?;
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        let acl = guard.entry(agent_id.to_string()).or_default();
        let mut moved = false;
        let mut remaining = Vec::with_capacity(acl.pending.len());
        let mut display_name = String::new();
        for entry in acl.pending.drain(..) {
            if entry.sender_address == norm {
                display_name = entry.display_name.clone();
                acl.approved_replay.push(entry);
                moved = true;
            } else {
                remaining.push(entry);
            }
        }
        acl.pending = remaining;
        acl.whitelist.insert(
            norm.clone(),
            MailUserInfo {
                remark: remark.to_string(),
                display_name,
            },
        );
        acl.blacklist.remove(&norm);
        self.persist_locked(&guard)?;
        Ok(moved)
    }

    /// Reject a pending sender: moves to blacklist and removes pending/replay queues.
    pub fn reject_pending(&self, agent_id: &str, sender: &str, remark: &str) -> Result<()> {
        self.add_to_blacklist(agent_id, sender, remark, "")
    }

    /// Drain all approved-replay entries awaiting agent wake-up for `agent_id`.
    pub fn take_approved_replay(&self, agent_id: &str) -> Result<Vec<MailPendingEntry>> {
        let mut guard = self
            .data
            .write()
            .map_err(|_| QwenPawError::Storage("mail ACL lock poisoned".into()))?;
        let Some(acl) = guard.get_mut(agent_id) else {
            return Ok(Vec::new());
        };
        if acl.approved_replay.is_empty() {
            return Ok(Vec::new());
        }
        let drained = std::mem::take(&mut acl.approved_replay);
        self.persist_locked(&guard)?;
        Ok(drained)
    }

    /// Convenience delegator matching `rule_matches`.
    pub fn rule_matches(rule: &MailAccessRule, sender: &str, subject: &str, body: &str) -> bool {
        rule_matches(rule, sender, subject, body)
    }

    /// Convenience delegator matching `should_wake_agent`.
    pub fn should_wake_agent(mode: MailPushMode, matched: &[MailAccessRule]) -> bool {
        should_wake_agent(mode, matched)
    }

    /// Convenience delegator matching `build_wake_prompt`.
    pub fn build_wake_prompt(
        sender: &str,
        subject: &str,
        date: &str,
        uid: u64,
        folder: &str,
        param: &str,
    ) -> String {
        build_wake_prompt(sender, subject, date, uid, folder, param)
    }
}

/// Extracted email header & body preview metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessagePreview {
    pub uid: u64,
    pub folder: String,
    pub sender: String,
    pub sender_address: String,
    pub display_name: String,
    pub subject: String,
    pub date: String,
    pub body_preview: String,
}

/// Parse an RFC 2822 / MIME email payload into a [`MailMessagePreview`].
///
/// Decodes RFC 2047 encoded headers (`=?UTF-8?B?...?=` / `=?UTF-8?Q?...?=`),
/// extracts multipart `text/plain` (or `text/html` converted via `html_to_markdown`),
/// and handles Base64 and Quoted-Printable transfer encodings.
pub fn extract_message_preview(raw_rfc2822: &[u8], uid: u64, folder: &str) -> MailMessagePreview {
    let raw_str = String::from_utf8_lossy(raw_rfc2822);
    let (header_block, body_block) = split_header_body(&raw_str);
    let headers = parse_headers(header_block);

    let raw_from = decode_rfc2047(headers.get("from").map(String::as_str).unwrap_or(""));
    let (display_name, sender_address) = parse_email_address(&raw_from);
    let subject = decode_rfc2047(headers.get("subject").map(String::as_str).unwrap_or(""));
    let date = headers.get("date").cloned().unwrap_or_default();

    let content_type = headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("text/plain");
    let transfer_enc = headers
        .get("content-transfer-encoding")
        .map(String::as_str)
        .unwrap_or("");

    let body_text = extract_mime_text(content_type, transfer_enc, body_block);
    let body_preview: String = body_text
        .trim()
        .chars()
        .take(BODY_PREVIEW_MAX_CHARS)
        .collect();

    MailMessagePreview {
        uid,
        folder: if folder.is_empty() {
            "INBOX".to_string()
        } else {
            folder.to_string()
        },
        sender: raw_from,
        sender_address,
        display_name,
        subject,
        date,
        body_preview,
    }
}

fn split_header_body(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn parse_headers(header_block: &str) -> BTreeMap<String, String> {
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut current_key: Option<String> = None;
    for raw_line in header_block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some(ref key) = current_key {
                if let Some(val) = headers.get_mut(key) {
                    val.push(' ');
                    val.push_str(line.trim());
                }
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_lowercase();
            headers.insert(key.clone(), v.trim().to_string());
            current_key = Some(key);
        }
    }
    headers
}

fn parse_email_address(raw_from: &str) -> (String, String) {
    let trimmed = raw_from.trim();
    if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if lt < gt {
            let addr = trimmed[lt + 1..gt].trim().to_lowercase();
            let name = trimmed[..lt].trim().trim_matches('"').trim().to_string();
            return (name, addr);
        }
    }
    (String::new(), trimmed.to_lowercase())
}

fn decode_rfc2047(input: &str) -> String {
    static WORD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = WORD_RE.get_or_init(|| Regex::new(r"(?i)=\?([^?]+)\?([BQ])\?([^?]*)\?=").ok());
    let Some(re) = re else {
        return input.to_string();
    };
    re.replace_all(input, |caps: &regex::Captures<'_>| {
        let encoding = caps.get(2).map_or("", |m| m.as_str());
        let encoded = caps.get(3).map_or("", |m| m.as_str());
        if encoding.eq_ignore_ascii_case("B") {
            base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_else(|_| encoded.to_string())
        } else {
            let underscored = encoded.replace('_', " ");
            decode_quoted_printable(&underscored)
        }
    })
    .into_owned()
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_transfer_body(transfer_enc: &str, body: &str) -> String {
    let enc = transfer_enc.trim().to_lowercase();
    if enc == "base64" {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|_| body.to_string())
    } else if enc == "quoted-printable" {
        decode_quoted_printable(body)
    } else {
        body.to_string()
    }
}

fn extract_boundary(content_type: &str) -> Option<String> {
    static BOUNDARY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = BOUNDARY_RE.get_or_init(|| Regex::new(r#"(?i)boundary=(?:"([^"]+)"|([^\s;]+))"#).ok());
    let caps = re.as_ref()?.captures(content_type)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .map(|m| m.as_str().to_string())
}

fn extract_mime_text(content_type: &str, transfer_enc: &str, body: &str) -> String {
    let ct_lower = content_type.to_lowercase();
    if ct_lower.starts_with("multipart/") {
        if let Some(boundary) = extract_boundary(content_type) {
            let delimiter = format!("--{boundary}");
            let mut plain_text: Option<String> = None;
            let mut html_text: Option<String> = None;
            for part in body.split(&delimiter).skip(1) {
                let part = part.trim_start_matches(['\r', '\n']);
                if part.starts_with("--") || part.is_empty() {
                    continue;
                }
                let (p_hdr, p_body) = split_header_body(part);
                let hdrs = parse_headers(p_hdr);
                let p_ct = hdrs
                    .get("content-type")
                    .map(String::as_str)
                    .unwrap_or("text/plain");
                let p_enc = hdrs
                    .get("content-transfer-encoding")
                    .map(String::as_str)
                    .unwrap_or("");
                let p_ct_l = p_ct.to_lowercase();
                if p_ct_l.starts_with("multipart/") {
                    let nested = extract_mime_text(p_ct, p_enc, p_body);
                    if !nested.trim().is_empty() && plain_text.is_none() {
                        plain_text = Some(nested);
                    }
                } else if p_ct_l.starts_with("text/plain") && plain_text.is_none() {
                    plain_text = Some(decode_transfer_body(p_enc, p_body));
                } else if p_ct_l.starts_with("text/html") && html_text.is_none() {
                    html_text = Some(html_to_markdown(&decode_transfer_body(p_enc, p_body)));
                }
            }
            if let Some(t) = plain_text {
                return t;
            }
            if let Some(h) = html_text {
                return h;
            }
        }
    }

    let decoded = decode_transfer_body(transfer_enc, body);
    if ct_lower.starts_with("text/html") {
        html_to_markdown(&decoded)
    } else {
        decoded
    }
}

/// Configuration for [`MailMonitorService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMonitorConfig {
    pub agent_id: String,
    #[serde(default)]
    pub imap_host: String,
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    #[serde(default)]
    pub username: String,
    /// Plaintext or `ENC:`-encrypted password (decrypted via `qwenpaw_security::SecretStore`).
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_folder")]
    pub folder: String,
    #[serde(default = "default_poll_secs")]
    pub poll_interval_seconds: u64,
    #[serde(default)]
    pub policy: MailAccessPolicy,
}

fn default_imap_port() -> u16 {
    993
}

fn default_folder() -> String {
    "INBOX".to_string()
}

fn default_poll_secs() -> u64 {
    60
}

/// Live status snapshot of [`MailMonitorService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMonitorStatus {
    pub running: bool,
    pub paused: bool,
    pub last_uid: u64,
    pub processed_count: u64,
    pub replayed_count: u64,
    pub last_error: Option<String>,
}

/// Async mailbox polling abstraction (implemented by real IMAP clients or test fixtures).
#[async_trait]
pub trait MailMailboxSource: Send + Sync {
    /// Fetch newly arrived messages with UID strictly greater than `after_uid`.
    async fn fetch_new_messages(&self, after_uid: u64) -> Result<Vec<MailMessagePreview>>;

    /// Apply a deterministic mailbox action (`"mark_read"` or `"move"`) to `uid`.
    async fn apply_action(&self, uid: u64, action: &str, param: &str) -> Result<()> {
        let _ = (uid, action, param);
        Ok(())
    }
}

struct MonitorRuntimeState {
    running: bool,
    last_uid: u64,
    processed_count: u64,
    replayed_count: u64,
    seen_uids: BTreeSet<u64>,
    last_error: Option<String>,
}

/// Realtime mail polling & ACL-enforced wake-up service.
#[derive(Clone)]
pub struct MailMonitorService {
    config: MailMonitorConfig,
    source: Arc<dyn MailMailboxSource>,
    acl: MailAccessControl,
    dispatcher: Arc<dyn JobDispatcher>,
    inbox: Option<InboxStore>,
    paused: Arc<AtomicBool>,
    state: Arc<RwLock<MonitorRuntimeState>>,
    loop_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl MailMonitorService {
    pub fn new(
        config: MailMonitorConfig,
        source: Arc<dyn MailMailboxSource>,
        acl: MailAccessControl,
        dispatcher: Arc<dyn JobDispatcher>,
    ) -> Self {
        Self {
            config,
            source,
            acl,
            dispatcher,
            inbox: None,
            paused: Arc::new(AtomicBool::new(false)),
            state: Arc::new(RwLock::new(MonitorRuntimeState {
                running: false,
                last_uid: 0,
                processed_count: 0,
                replayed_count: 0,
                seen_uids: BTreeSet::new(),
                last_error: None,
            })),
            loop_handle: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_inbox(mut self, inbox: InboxStore) -> Self {
        self.inbox = Some(inbox);
        self
    }

    /// Resolve the configured IMAP password, decrypting `ENC:` tokens via `SecretStore`.
    pub fn resolved_password(&self, store: &SecretStore) -> Result<String> {
        if SecretStore::is_encrypted(&self.config.password) {
            store.try_decrypt(&self.config.password)
        } else {
            Ok(self.config.password.clone())
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> MailMonitorStatus {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        MailMonitorStatus {
            running: guard.running,
            paused: self.is_paused(),
            last_uid: guard.last_uid,
            processed_count: guard.processed_count,
            replayed_count: guard.replayed_count,
            last_error: guard.last_error.clone(),
        }
    }

    /// Start the periodic poll/reconnect background loop.
    pub async fn start(&self) -> Result<()> {
        {
            let mut st = self
                .state
                .write()
                .map_err(|_| QwenPawError::Storage("mail monitor lock poisoned".into()))?;
            if st.running {
                return Ok(());
            }
            st.running = true;
        }
        let svc = self.clone();
        let interval = Duration::from_secs(self.config.poll_interval_seconds.max(1));
        let handle = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                let running = svc.state.read().map(|s| s.running).unwrap_or(false);
                if !running {
                    break;
                }
                if !svc.is_paused() {
                    match svc.poll_once().await {
                        Ok(_) => {
                            backoff = Duration::from_secs(2);
                            tokio::time::sleep(interval).await;
                        }
                        Err(err) => {
                            if let Ok(mut st) = svc.state.write() {
                                st.last_error = Some(err.to_string());
                            }
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(60));
                        }
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });
        *self.loop_handle.lock().await = Some(handle);
        Ok(())
    }

    /// Stop the background polling loop.
    pub async fn stop(&self) {
        if let Ok(mut st) = self.state.write() {
            st.running = false;
        }
        if let Some(handle) = self.loop_handle.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Execute one poll cycle: replay approved pending emails, then fetch and process new UIDs.
    pub async fn poll_once(&self) -> Result<usize> {
        if self.is_paused() {
            return Ok(0);
        }
        let replayed = self.replay_approved().await?;
        let after_uid = self.state.read().map(|s| s.last_uid).unwrap_or(0);
        let messages = self.source.fetch_new_messages(after_uid).await?;
        let mut count = replayed;
        for msg in messages {
            if self.is_paused() {
                break;
            }
            let already_seen = self
                .state
                .read()
                .map(|s| msg.uid != 0 && s.seen_uids.contains(&msg.uid))
                .unwrap_or(false);
            if already_seen {
                continue;
            }
            self.process_message(&msg).await?;
            if let Ok(mut st) = self.state.write() {
                if msg.uid > st.last_uid {
                    st.last_uid = msg.uid;
                }
                if msg.uid != 0 {
                    st.seen_uids.insert(msg.uid);
                }
                st.processed_count += 1;
                st.last_error = None;
            }
            count += 1;
        }
        Ok(count)
    }

    /// Process a single newly arrived email through ACL -> deterministic rules -> agent wake -> inbox.
    pub async fn process_message(&self, msg: &MailMessagePreview) -> Result<()> {
        if self.config.policy.acl_enabled {
            match self
                .acl
                .check_sender(&self.config.agent_id, &msg.sender_address)
            {
                MailAccessDecision::Deny => return Ok(()),
                MailAccessDecision::Unknown | MailAccessDecision::Pending => {
                    self.acl.record_pending(&self.config.agent_id, msg)?;
                    return Ok(());
                }
                MailAccessDecision::Allow => {}
            }
        }

        let matched = match_rules(
            &self.config.policy.rules,
            &msg.sender,
            &msg.subject,
            &msg.body_preview,
        );

        let mut wake_param = String::new();
        for rule in &matched {
            match rule.action.as_str() {
                "mark_read" | "move" => {
                    let _ = self
                        .source
                        .apply_action(msg.uid, &rule.action, &rule.param)
                        .await;
                }
                "notify" => {
                    self.emit_inbox(
                        "mail_rule_notify",
                        "info",
                        format!("Mail matched rule: {}", msg.subject),
                        &msg.body_preview,
                        msg.uid,
                    );
                }
                "wake_agent" if wake_param.is_empty() => {
                    wake_param = rule.param.clone();
                }
                _ => {}
            }
        }

        if should_wake_agent(self.config.policy.mode, &matched) {
            let prompt = build_wake_prompt(
                &msg.sender,
                &msg.subject,
                &msg.date,
                msg.uid,
                &msg.folder,
                &wake_param,
            );
            let outcome = self
                .dispatcher
                .dispatch_heartbeat(
                    &self.config.agent_id,
                    &prompt,
                    "inbox",
                    Some("console"),
                    Some("main"),
                    Some("main"),
                )
                .await?;
            self.emit_inbox(
                "auto_handled",
                "success",
                format!("Auto-handled mail: {}", msg.subject),
                &outcome.summary,
                msg.uid,
            );
        }

        self.emit_inbox(
            "new_email",
            "info",
            format!("New email from {}: {}", msg.sender_address, msg.subject),
            &msg.body_preview,
            msg.uid,
        );
        Ok(())
    }

    /// Replay all approved pending messages waiting in `approved_replay`.
    pub async fn replay_approved(&self) -> Result<usize> {
        let entries = self.acl.take_approved_replay(&self.config.agent_id)?;
        let mut replayed = 0usize;
        for entry in entries {
            for msg in entry.messages {
                let prompt = build_wake_prompt(
                    &entry.sender_address,
                    &msg.subject,
                    &msg.date,
                    msg.uid,
                    &self.config.folder,
                    "",
                );
                let outcome = self
                    .dispatcher
                    .dispatch_heartbeat(
                        &self.config.agent_id,
                        &prompt,
                        "inbox",
                        Some("console"),
                        Some("main"),
                        Some("main"),
                    )
                    .await?;
                self.emit_inbox(
                    "auto_handled",
                    "success",
                    format!("Replayed approved mail: {}", msg.subject),
                    &outcome.summary,
                    msg.uid,
                );
                replayed += 1;
            }
        }
        if replayed > 0 {
            if let Ok(mut st) = self.state.write() {
                st.replayed_count += replayed as u64;
            }
        }
        Ok(replayed)
    }

    fn emit_inbox(&self, event_type: &str, status: &str, title: String, body: &str, uid: u64) {
        if let Some(ref inbox) = self.inbox {
            let mut payload: BTreeMap<String, Value> = BTreeMap::new();
            payload.insert("uid".into(), json!(uid));
            payload.insert("folder".into(), json!(self.config.folder));
            let _ = inbox.append_event(
                Some(&self.config.agent_id),
                "mail",
                Some(MAIL_SOURCE_ID),
                event_type,
                status,
                title,
                body,
                Some("info"),
                Some(payload),
            );
        }
    }
}

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
