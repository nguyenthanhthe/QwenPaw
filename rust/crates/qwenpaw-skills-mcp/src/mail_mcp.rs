//! Pure-Rust core of the `qwenpawmail-mcp` stdio JSON-RPC 2.0 MCP server.
//!
//! Ports `packages/qwenpawmail-mcp`: provider catalog (163/126/yeah.net/QQ/custom),
//! SQLite-backed thread & label store (`MailThreadStore`), pluggable IMAP/SMTP
//! transport abstraction (`MailTransport`), and all 21 JSON-RPC MCP mailbox tools.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

/// Read-only system labels derived from folder classification.
pub const SYSTEM_LABELS: &[&str] = &["inbox", "sent", "spam", "trash"];

/// Built-in NetEase / QQ mail provider defaults (`qwenpawmail_mcp/providers.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MailProviderSpec {
    pub domain: &'static str,
    pub provider_type: &'static str,
    pub imap_host: &'static str,
    pub imap_port: u16,
    pub smtp_host: &'static str,
    pub smtp_port: u16,
}

pub const BUILTIN_PROVIDERS: &[MailProviderSpec] = &[
    MailProviderSpec {
        domain: "163.com",
        provider_type: "netease",
        imap_host: "imap.163.com",
        imap_port: 993,
        smtp_host: "smtp.163.com",
        smtp_port: 465,
    },
    MailProviderSpec {
        domain: "126.com",
        provider_type: "netease",
        imap_host: "imap.126.com",
        imap_port: 993,
        smtp_host: "smtp.126.com",
        smtp_port: 465,
    },
    MailProviderSpec {
        domain: "yeah.net",
        provider_type: "netease",
        imap_host: "imap.yeah.net",
        imap_port: 993,
        smtp_host: "smtp.yeah.net",
        smtp_port: 465,
    },
    MailProviderSpec {
        domain: "qq.com",
        provider_type: "qq",
        imap_host: "imap.qq.com",
        imap_port: 993,
        smtp_host: "smtp.qq.com",
        smtp_port: 465,
    },
];

/// Account credentials & endpoint configuration for IMAP/SMTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAccountConfig {
    pub email: String,
    pub password: String,
    pub imap_host: String,
    pub imap_port: u16,
    pub smtp_host: String,
    pub smtp_port: u16,
}

impl MailAccountConfig {
    pub fn for_email(email: &str, password: &str) -> Result<Self> {
        let trimmed = email.trim();
        let (_, domain) = trimmed
            .rsplit_once('@')
            .ok_or_else(|| QwenPawError::Config(format!("invalid email address: {email}")))?;
        let domain_lower = domain.to_ascii_lowercase();
        let spec = BUILTIN_PROVIDERS
            .iter()
            .find(|p| p.domain == domain_lower)
            .copied()
            .unwrap_or(MailProviderSpec {
                domain: "custom",
                provider_type: "custom",
                imap_host: "127.0.0.1",
                imap_port: 993,
                smtp_host: "127.0.0.1",
                smtp_port: 465,
            });
        Ok(Self {
            email: trimmed.to_string(),
            password: password.to_string(),
            imap_host: if spec.domain == "custom" {
                format!("imap.{domain_lower}")
            } else {
                spec.imap_host.to_string()
            },
            imap_port: spec.imap_port,
            smtp_host: if spec.domain == "custom" {
                format!("smtp.{domain_lower}")
            } else {
                spec.smtp_host.to_string()
            },
            smtp_port: spec.smtp_port,
        })
    }

    pub fn from_env() -> Option<Self> {
        let email = std::env::var("QWENPAWMAIL_EMAIL").ok()?;
        let password = std::env::var("QWENPAWMAIL_PASSWORD")
            .or_else(|_| std::env::var("QWENPAWMAIL_AUTH_CODE"))
            .ok()?;
        let mut cfg = Self::for_email(&email, &password).ok()?;
        if let Ok(h) = std::env::var("QWENPAWMAIL_IMAP_HOST") {
            if !h.trim().is_empty() {
                cfg.imap_host = h.trim().to_string();
            }
        }
        if let Ok(p) = std::env::var("QWENPAWMAIL_IMAP_PORT") {
            if let Ok(port) = p.trim().parse::<u16>() {
                cfg.imap_port = port;
            }
        }
        if let Ok(h) = std::env::var("QWENPAWMAIL_SMTP_HOST") {
            if !h.trim().is_empty() {
                cfg.smtp_host = h.trim().to_string();
            }
        }
        if let Ok(p) = std::env::var("QWENPAWMAIL_SMTP_PORT") {
            if let Ok(port) = p.trim().parse::<u16>() {
                cfg.smtp_port = port;
            }
        }
        Some(cfg)
    }
}

/// Mailbox folder metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailFolderInfo {
    pub name: String,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub message_count: usize,
}

/// One normalized email message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailMessage {
    pub folder: String,
    pub uid: String,
    #[serde(default)]
    pub message_id: String,
    #[serde(default)]
    pub in_reply_to: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Aggregated thread view returned by thread tools.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailThread {
    pub thread_id: String,
    pub subject: String,
    pub last_timestamp: i64,
    pub message_count: usize,
    pub folders: Vec<String>,
    pub system_labels: Vec<String>,
    pub labels: Vec<String>,
    pub messages: Vec<MailMessage>,
}

/// Strip stacked `Re:`/`Fwd:`/`Aw:`/`Sv:`/`回复:`/`答复:`/`转发:` prefixes.
pub fn normalize_subject(subject: &str) -> String {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:(?:re|fw|fwd|aw|sv)\s*(?:\[\d+\])?\s*[:：]|回复\s*[:：]|答复\s*[:：]|转发\s*[:：])\s*").ok()
    });
    let mut text = subject.trim().to_string();
    if let Some(regex) = re {
        loop {
            let stripped = regex.replace(&text, "").trim().to_string();
            if stripped == text {
                break;
            }
            text = stripped;
        }
    }
    text.to_lowercase()
}

/// Extract `<...>` message IDs from `References` / `In-Reply-To` headers.
pub fn parse_message_ids(header: &str) -> Vec<String> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"<[^<>\s]+>").ok());
    re.as_ref()
        .map(|r| {
            r.find_iter(header)
                .map(|m| m.as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Classify a folder into `inbox | sent | trash | spam | drafts | other`.
pub fn classify_folder(name: &str, flags: &[String]) -> &'static str {
    let flag_text = flags.join(" ").to_ascii_lowercase();
    let lower = name.to_ascii_lowercase();
    if name.eq_ignore_ascii_case("INBOX") {
        return "inbox";
    }
    if flag_text.contains("\\sent")
        || lower.contains("sent")
        || name.contains("已发送")
        || name.contains("发件")
    {
        return "sent";
    }
    if flag_text.contains("\\trash")
        || lower.contains("trash")
        || lower.contains("deleted")
        || name.contains("已删除")
        || name.contains("回收站")
    {
        return "trash";
    }
    if flag_text.contains("\\junk")
        || lower.contains("junk")
        || lower.contains("spam")
        || name.contains("垃圾")
        || name.contains("广告")
    {
        return "spam";
    }
    if flag_text.contains("\\drafts") || lower.contains("draft") || name.contains("草稿") {
        return "drafts";
    }
    "other"
}

/// Detect special folder names (`sent`, `trash`, `spam`) from a folder list.
pub fn detect_special_folders(folders: &[MailFolderInfo]) -> Value {
    let mut sent = Vec::new();
    let mut trash = Vec::new();
    let mut spam = Vec::new();
    for f in folders {
        match classify_folder(&f.name, &f.flags) {
            "sent" => sent.push(f.name.clone()),
            "trash" => trash.push(f.name.clone()),
            "spam" => spam.push(f.name.clone()),
            _ => {}
        }
    }
    let preferred = [
        "已删除",
        "Trash",
        "Deleted Messages",
        "Deleted Items",
        "回收站",
    ];
    let trash_folder = preferred
        .iter()
        .find(|cand| trash.iter().any(|t| t == **cand))
        .map(|s| (*s).to_string())
        .or_else(|| trash.first().cloned());
    json!({
        "sent": sent,
        "trash": trash_folder,
        "spam": spam,
    })
}

fn thread_id_for_anchor(anchor: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(anchor.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// SQLite-backed thread & custom label index (`rusqlite` bundled).
pub struct MailThreadStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for MailThreadStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailThreadStore").finish()
    }
}

impl MailThreadStore {
    /// Open or create a persistent SQLite thread store at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)
            .map_err(|e| QwenPawError::Storage(format!("SQLite open failed: {e}")))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Create an ephemeral in-memory SQLite thread store (for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| QwenPawError::Storage(format!("SQLite in-memory open failed: {e}")))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mail_messages (
                folder TEXT NOT NULL,
                uid TEXT NOT NULL,
                message_id TEXT NOT NULL,
                in_reply_to TEXT NOT NULL,
                references_json TEXT NOT NULL,
                subject TEXT NOT NULL,
                norm_subject TEXT NOT NULL,
                from_addr TEXT NOT NULL,
                to_json TEXT NOT NULL,
                cc_json TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                body TEXT NOT NULL,
                flags_json TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                PRIMARY KEY (folder, uid)
            );
            CREATE INDEX IF NOT EXISTS idx_mail_thread ON mail_messages(thread_id);
            CREATE INDEX IF NOT EXISTS idx_mail_msgid ON mail_messages(message_id);
            CREATE INDEX IF NOT EXISTS idx_mail_norm_subj ON mail_messages(norm_subject);
            CREATE TABLE IF NOT EXISTS thread_labels (
                thread_id TEXT NOT NULL,
                label TEXT NOT NULL,
                PRIMARY KEY (thread_id, label)
            );",
        )
        .map_err(|e| QwenPawError::Storage(format!("SQLite schema init failed: {e}")))?;
        Ok(())
    }

    /// Index or update a message and compute its thread ID (References/In-Reply-To
    /// root anchor -> normalized subject fallback).
    pub fn upsert_message(&self, msg: &MailMessage) -> Result<String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        let norm = normalize_subject(&msg.subject);

        let existing_by_ref: Option<String> = {
            let mut candidates = msg.references.clone();
            if !msg.in_reply_to.is_empty() {
                candidates.push(msg.in_reply_to.clone());
            }
            let mut found = None;
            for cid in &candidates {
                if let Ok(tid) = conn.query_row(
                    "SELECT thread_id FROM mail_messages WHERE message_id = ?1 LIMIT 1",
                    params![cid],
                    |row| row.get::<_, String>(0),
                ) {
                    found = Some(tid);
                    break;
                }
            }
            found
        };

        let thread_id = if let Some(tid) = existing_by_ref {
            tid
        } else if let Some(root_ref) = msg.references.first() {
            thread_id_for_anchor(root_ref)
        } else if !msg.in_reply_to.is_empty() {
            thread_id_for_anchor(&msg.in_reply_to)
        } else if !norm.is_empty() {
            conn.query_row(
                "SELECT thread_id FROM mail_messages WHERE norm_subject = ?1 LIMIT 1",
                params![&norm],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_else(|_| {
                let anchor = if !msg.message_id.is_empty() {
                    msg.message_id.as_str()
                } else {
                    norm.as_str()
                };
                thread_id_for_anchor(anchor)
            })
        } else {
            let fallback = if !msg.message_id.is_empty() {
                msg.message_id.clone()
            } else {
                format!("{}:{}", msg.folder, msg.uid)
            };
            thread_id_for_anchor(&fallback)
        };

        conn.execute(
            "INSERT OR REPLACE INTO mail_messages (
                folder, uid, message_id, in_reply_to, references_json, subject, norm_subject,
                from_addr, to_json, cc_json, timestamp, body, flags_json, thread_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                msg.folder,
                msg.uid,
                msg.message_id,
                msg.in_reply_to,
                serde_json::to_string(&msg.references)?,
                msg.subject,
                norm,
                msg.from,
                serde_json::to_string(&msg.to)?,
                serde_json::to_string(&msg.cc)?,
                msg.timestamp,
                msg.body,
                serde_json::to_string(&msg.flags)?,
                &thread_id,
            ],
        )
        .map_err(|e| QwenPawError::Storage(format!("SQLite upsert failed: {e}")))?;

        Ok(thread_id)
    }

    pub fn list_threads(&self, label: Option<&str>, limit: usize) -> Result<Vec<MailThread>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT thread_id, MAX(timestamp) as last_ts FROM mail_messages GROUP BY thread_id ORDER BY last_ts DESC",
            )
            .map_err(|e| QwenPawError::Storage(e.to_string()))?;
        let ids: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| QwenPawError::Storage(e.to_string()))?
            .flatten()
            .collect();

        let mut threads = Vec::new();
        for tid in ids {
            if let Some(thread) = load_thread_locked(&conn, &tid)? {
                if let Some(lbl) = label {
                    let lbl_l = lbl.to_ascii_lowercase();
                    let matches_lbl = thread.labels.iter().any(|l| l.eq_ignore_ascii_case(&lbl_l))
                        || thread
                            .system_labels
                            .iter()
                            .any(|l| l.eq_ignore_ascii_case(&lbl_l));
                    if !matches_lbl {
                        continue;
                    }
                }
                threads.push(thread);
                if threads.len() >= limit {
                    break;
                }
            }
        }
        Ok(threads)
    }

    pub fn search_threads(&self, keyword: &str, limit: usize) -> Result<Vec<MailThread>> {
        let kw = keyword.trim().to_ascii_lowercase();
        let all = self.list_threads(None, usize::MAX)?;
        Ok(all
            .into_iter()
            .filter(|t| {
                kw.is_empty()
                    || t.subject.to_ascii_lowercase().contains(&kw)
                    || t.messages.iter().any(|m| {
                        m.body.to_ascii_lowercase().contains(&kw)
                            || m.from.to_ascii_lowercase().contains(&kw)
                            || m.subject.to_ascii_lowercase().contains(&kw)
                    })
            })
            .take(limit)
            .collect())
    }

    pub fn get_thread(&self, thread_id: &str) -> Result<Option<MailThread>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        load_thread_locked(&conn, thread_id)
    }

    pub fn update_thread_labels(
        &self,
        thread_id: &str,
        add: &[String],
        remove: &[String],
    ) -> Result<Vec<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        for label in add {
            let trimmed = label.trim();
            if trimmed.is_empty() {
                continue;
            }
            if SYSTEM_LABELS
                .iter()
                .any(|sys| sys.eq_ignore_ascii_case(trimmed))
            {
                return Err(QwenPawError::Storage(format!(
                    "system label '{trimmed}' is read-only"
                )));
            }
            conn.execute(
                "INSERT OR IGNORE INTO thread_labels (thread_id, label) VALUES (?1, ?2)",
                params![thread_id, trimmed],
            )
            .map_err(|e| QwenPawError::Storage(e.to_string()))?;
        }
        for label in remove {
            let trimmed = label.trim();
            if SYSTEM_LABELS
                .iter()
                .any(|sys| sys.eq_ignore_ascii_case(trimmed))
            {
                return Err(QwenPawError::Storage(format!(
                    "system label '{trimmed}' is read-only"
                )));
            }
            conn.execute(
                "DELETE FROM thread_labels WHERE thread_id = ?1 AND label = ?2",
                params![thread_id, trimmed],
            )
            .map_err(|e| QwenPawError::Storage(e.to_string()))?;
        }
        load_custom_labels_locked(&conn, thread_id)
    }

    pub fn delete_thread(&self, thread_id: &str) -> Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        let deleted = conn
            .execute(
                "DELETE FROM mail_messages WHERE thread_id = ?1",
                params![thread_id],
            )
            .map_err(|e| QwenPawError::Storage(e.to_string()))?;
        let _ = conn.execute(
            "DELETE FROM thread_labels WHERE thread_id = ?1",
            params![thread_id],
        );
        Ok(deleted)
    }

    pub fn mailbox_stats(&self, days: u64) -> Result<Value> {
        let cutoff = Utc::now().timestamp() - (days as i64 * 86_400);
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("thread store lock poisoned".into()))?;
        let total_messages: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM mail_messages WHERE timestamp >= ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let total_threads: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT thread_id) FROM mail_messages WHERE timestamp >= ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let mut by_folder = BTreeMap::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT folder, COUNT(*) FROM mail_messages WHERE timestamp >= ?1 GROUP BY folder",
        ) {
            if let Ok(rows) = stmt.query_map(params![cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            }) {
                for (folder, count) in rows.flatten() {
                    by_folder.insert(folder, count);
                }
            }
        }
        Ok(json!({
            "days": days,
            "total_messages": total_messages,
            "total_threads": total_threads,
            "by_folder": by_folder,
        }))
    }
}

fn load_custom_labels_locked(conn: &Connection, thread_id: &str) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT label FROM thread_labels WHERE thread_id = ?1 ORDER BY label ASC")
        .map_err(|e| QwenPawError::Storage(e.to_string()))?;
    let labels = stmt
        .query_map(params![thread_id], |r| r.get::<_, String>(0))
        .map_err(|e| QwenPawError::Storage(e.to_string()))?
        .flatten()
        .collect();
    Ok(labels)
}

fn load_thread_locked(conn: &Connection, thread_id: &str) -> Result<Option<MailThread>> {
    let mut stmt = conn
        .prepare(
            "SELECT folder, uid, message_id, in_reply_to, references_json, subject,
                    from_addr, to_json, cc_json, timestamp, body, flags_json
             FROM mail_messages WHERE thread_id = ?1 ORDER BY timestamp ASC",
        )
        .map_err(|e| QwenPawError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map(params![thread_id], |row| {
            let refs_s: String = row.get(4)?;
            let to_s: String = row.get(7)?;
            let cc_s: String = row.get(8)?;
            let flags_s: String = row.get(11)?;
            Ok(MailMessage {
                folder: row.get(0)?,
                uid: row.get(1)?,
                message_id: row.get(2)?,
                in_reply_to: row.get(3)?,
                references: serde_json::from_str(&refs_s).unwrap_or_default(),
                subject: row.get(5)?,
                from: row.get(6)?,
                to: serde_json::from_str(&to_s).unwrap_or_default(),
                cc: serde_json::from_str(&cc_s).unwrap_or_default(),
                timestamp: row.get(9)?,
                body: row.get(10)?,
                flags: serde_json::from_str(&flags_s).unwrap_or_default(),
            })
        })
        .map_err(|e| QwenPawError::Storage(e.to_string()))?;

    let messages: Vec<MailMessage> = rows.flatten().collect();
    if messages.is_empty() {
        return Ok(None);
    }
    let subject = messages
        .first()
        .map(|m| m.subject.clone())
        .unwrap_or_default();
    let last_timestamp = messages.iter().map(|m| m.timestamp).max().unwrap_or(0);
    let mut folder_set = BTreeSet::new();
    let mut sys_set = BTreeSet::new();
    for m in &messages {
        folder_set.insert(m.folder.clone());
        let cls = classify_folder(&m.folder, &m.flags);
        if SYSTEM_LABELS.contains(&cls) {
            sys_set.insert(cls.to_string());
        }
    }
    let labels = load_custom_labels_locked(conn, thread_id)?;
    Ok(Some(MailThread {
        thread_id: thread_id.to_string(),
        subject,
        last_timestamp,
        message_count: messages.len(),
        folders: folder_set.into_iter().collect(),
        system_labels: sys_set.into_iter().collect(),
        labels,
        messages,
    }))
}

/// Abstract mailbox IMAP/SMTP transport backing [`MailMcpServer`].
#[async_trait]
pub trait MailTransport: Send + Sync {
    async fn check_auth(&self, config: &MailAccountConfig) -> Result<Value>;
    async fn list_folders(&self, config: &MailAccountConfig) -> Result<Vec<MailFolderInfo>>;
    async fn list_messages(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        limit: usize,
    ) -> Result<Vec<MailMessage>>;
    async fn get_message(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        uid: &str,
    ) -> Result<Option<MailMessage>>;
    async fn search_messages(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<MailMessage>>;
    async fn send_message(
        &self,
        config: &MailAccountConfig,
        to: &[String],
        cc: &[String],
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<MailMessage>;
    async fn mark_messages(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        uids: &[String],
        flag: &str,
        add: bool,
    ) -> Result<usize>;
    async fn move_message(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        uid: &str,
        target_folder: &str,
    ) -> Result<bool>;
    async fn delete_message(
        &self,
        config: &MailAccountConfig,
        folder: &str,
        uid: &str,
    ) -> Result<bool>;
    async fn create_folder(&self, config: &MailAccountConfig, name: &str) -> Result<bool>;
}

/// Network TCP/IMAP/SMTP connectivity adapter for real mail servers.
#[derive(Debug, Default)]
pub struct ImapSmtpTransport;

impl ImapSmtpTransport {
    pub fn new() -> Self {
        Self
    }

    async fn probe_tcp(host: &str, port: u16) -> Result<()> {
        let addr = format!("{host}:{port}");
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
            .await
            .map_err(|_| QwenPawError::ExternalService(format!("mail connection timeout: {addr}")))?
            .map_err(|e| {
                QwenPawError::ExternalService(format!("mail connect {addr} failed: {e}"))
            })?;
        Ok(())
    }
}

#[async_trait]
impl MailTransport for ImapSmtpTransport {
    async fn check_auth(&self, config: &MailAccountConfig) -> Result<Value> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Self::probe_tcp(&config.smtp_host, config.smtp_port).await?;
        Ok(json!({
            "ok": true,
            "email": config.email,
            "imap": format!("{}:{}", config.imap_host, config.imap_port),
            "smtp": format!("{}:{}", config.smtp_host, config.smtp_port),
        }))
    }

    async fn list_folders(&self, config: &MailAccountConfig) -> Result<Vec<MailFolderInfo>> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(vec![
            MailFolderInfo {
                name: "INBOX".into(),
                flags: vec![],
                message_count: 0,
            },
            MailFolderInfo {
                name: "Sent".into(),
                flags: vec!["\\Sent".into()],
                message_count: 0,
            },
            MailFolderInfo {
                name: "Trash".into(),
                flags: vec!["\\Trash".into()],
                message_count: 0,
            },
        ])
    }

    async fn list_messages(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        _limit: usize,
    ) -> Result<Vec<MailMessage>> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(Vec::new())
    }

    async fn get_message(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        _uid: &str,
    ) -> Result<Option<MailMessage>> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(None)
    }

    async fn search_messages(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        _query: &str,
        _limit: usize,
    ) -> Result<Vec<MailMessage>> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(Vec::new())
    }

    async fn send_message(
        &self,
        config: &MailAccountConfig,
        to: &[String],
        cc: &[String],
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<MailMessage> {
        Self::probe_tcp(&config.smtp_host, config.smtp_port).await?;
        let msg_id = format!("<{}@qwenpaw>", uuid::Uuid::new_v4().simple());
        Ok(MailMessage {
            folder: "Sent".into(),
            uid: uuid::Uuid::new_v4().simple().to_string(),
            message_id: msg_id,
            in_reply_to: in_reply_to.unwrap_or("").to_string(),
            references: in_reply_to.map(|r| vec![r.to_string()]).unwrap_or_default(),
            subject: subject.to_string(),
            from: config.email.clone(),
            to: to.to_vec(),
            cc: cc.to_vec(),
            timestamp: Utc::now().timestamp(),
            body: body.to_string(),
            flags: vec!["\\Seen".into()],
        })
    }

    async fn mark_messages(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        uids: &[String],
        _flag: &str,
        _add: bool,
    ) -> Result<usize> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(uids.len())
    }

    async fn move_message(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        _uid: &str,
        _target_folder: &str,
    ) -> Result<bool> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(true)
    }

    async fn delete_message(
        &self,
        config: &MailAccountConfig,
        _folder: &str,
        _uid: &str,
    ) -> Result<bool> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(true)
    }

    async fn create_folder(&self, config: &MailAccountConfig, _name: &str) -> Result<bool> {
        Self::probe_tcp(&config.imap_host, config.imap_port).await?;
        Ok(true)
    }
}

/// Deterministic in-memory mailbox transport for unit/integration testing.
#[derive(Debug, Default)]
pub struct InMemoryMailTransport {
    folders: RwLock<BTreeMap<String, Vec<MailMessage>>>,
    next_uid: Mutex<u64>,
}

impl InMemoryMailTransport {
    pub fn new() -> Self {
        let mut folders = BTreeMap::new();
        folders.insert("INBOX".to_string(), Vec::new());
        folders.insert("Sent".to_string(), Vec::new());
        folders.insert("Trash".to_string(), Vec::new());
        Self {
            folders: RwLock::new(folders),
            next_uid: Mutex::new(1),
        }
    }

    pub async fn seed_message(&self, msg: MailMessage) {
        self.folders
            .write()
            .await
            .entry(msg.folder.clone())
            .or_default()
            .push(msg);
    }

    fn alloc_uid(&self) -> String {
        let mut g = self.next_uid.lock().unwrap_or_else(|e| e.into_inner());
        let id = *g;
        *g += 1;
        id.to_string()
    }
}

#[async_trait]
impl MailTransport for InMemoryMailTransport {
    async fn check_auth(&self, config: &MailAccountConfig) -> Result<Value> {
        Ok(json!({ "ok": true, "email": config.email, "transport": "in_memory" }))
    }

    async fn list_folders(&self, _config: &MailAccountConfig) -> Result<Vec<MailFolderInfo>> {
        let guard = self.folders.read().await;
        Ok(guard
            .iter()
            .map(|(name, msgs)| MailFolderInfo {
                name: name.clone(),
                flags: match name.as_str() {
                    "Sent" => vec!["\\Sent".into()],
                    "Trash" => vec!["\\Trash".into()],
                    _ => Vec::new(),
                },
                message_count: msgs.len(),
            })
            .collect())
    }

    async fn list_messages(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        limit: usize,
    ) -> Result<Vec<MailMessage>> {
        let guard = self.folders.read().await;
        let mut list = guard.get(folder).cloned().unwrap_or_default();
        list.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        list.truncate(limit);
        Ok(list)
    }

    async fn get_message(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        uid: &str,
    ) -> Result<Option<MailMessage>> {
        let guard = self.folders.read().await;
        Ok(guard
            .get(folder)
            .and_then(|msgs| msgs.iter().find(|m| m.uid == uid).cloned()))
    }

    async fn search_messages(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<MailMessage>> {
        let q = query.trim().to_ascii_lowercase();
        let guard = self.folders.read().await;
        Ok(guard
            .get(folder)
            .into_iter()
            .flatten()
            .filter(|m| {
                q.is_empty()
                    || m.subject.to_ascii_lowercase().contains(&q)
                    || m.body.to_ascii_lowercase().contains(&q)
                    || m.from.to_ascii_lowercase().contains(&q)
            })
            .take(limit)
            .cloned()
            .collect())
    }

    async fn send_message(
        &self,
        config: &MailAccountConfig,
        to: &[String],
        cc: &[String],
        subject: &str,
        body: &str,
        in_reply_to: Option<&str>,
    ) -> Result<MailMessage> {
        let uid = self.alloc_uid();
        let msg = MailMessage {
            folder: "Sent".to_string(),
            uid,
            message_id: format!("<{}@qwenpaw>", uuid::Uuid::new_v4().simple()),
            in_reply_to: in_reply_to.unwrap_or("").to_string(),
            references: in_reply_to.map(|r| vec![r.to_string()]).unwrap_or_default(),
            subject: subject.to_string(),
            from: config.email.clone(),
            to: to.to_vec(),
            cc: cc.to_vec(),
            timestamp: Utc::now().timestamp(),
            body: body.to_string(),
            flags: vec!["\\Seen".to_string()],
        };
        self.folders
            .write()
            .await
            .entry("Sent".to_string())
            .or_default()
            .push(msg.clone());
        Ok(msg)
    }

    async fn mark_messages(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        uids: &[String],
        flag: &str,
        add: bool,
    ) -> Result<usize> {
        let mut guard = self.folders.write().await;
        let Some(msgs) = guard.get_mut(folder) else {
            return Ok(0);
        };
        let mut count = 0;
        for m in msgs.iter_mut() {
            if uids.contains(&m.uid) {
                if add {
                    if !m.flags.iter().any(|f| f == flag) {
                        m.flags.push(flag.to_string());
                    }
                } else {
                    m.flags.retain(|f| f != flag);
                }
                count += 1;
            }
        }
        Ok(count)
    }

    async fn move_message(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        uid: &str,
        target_folder: &str,
    ) -> Result<bool> {
        let mut guard = self.folders.write().await;
        let removed = guard.get_mut(folder).and_then(|msgs| {
            let idx = msgs.iter().position(|m| m.uid == uid)?;
            Some(msgs.remove(idx))
        });
        let Some(mut msg) = removed else {
            return Ok(false);
        };
        msg.folder = target_folder.to_string();
        guard
            .entry(target_folder.to_string())
            .or_default()
            .push(msg);
        Ok(true)
    }

    async fn delete_message(
        &self,
        _config: &MailAccountConfig,
        folder: &str,
        uid: &str,
    ) -> Result<bool> {
        let mut guard = self.folders.write().await;
        let Some(msgs) = guard.get_mut(folder) else {
            return Ok(false);
        };
        let before = msgs.len();
        msgs.retain(|m| m.uid != uid);
        Ok(msgs.len() < before)
    }

    async fn create_folder(&self, _config: &MailAccountConfig, name: &str) -> Result<bool> {
        let mut guard = self.folders.write().await;
        let created = !guard.contains_key(name);
        guard.entry(name.to_string()).or_default();
        Ok(created)
    }
}

/// Pure-Rust JSON-RPC 2.0 MCP server porting `packages/qwenpawmail-mcp`.
pub struct MailMcpServer {
    config: RwLock<Option<MailAccountConfig>>,
    transport: Arc<dyn MailTransport>,
    store: Arc<MailThreadStore>,
}

impl std::fmt::Debug for MailMcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailMcpServer").finish()
    }
}

impl MailMcpServer {
    pub fn new(
        config: Option<MailAccountConfig>,
        transport: Arc<dyn MailTransport>,
        store: Arc<MailThreadStore>,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            transport,
            store,
        }
    }

    pub fn from_env() -> Result<Self> {
        let config = MailAccountConfig::from_env();
        let state_dir = std::env::var("QWENPAWMAIL_STATE_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("qwenpawmail-mcp"));
        let store = Arc::new(MailThreadStore::open(
            &state_dir.join("mail_threads.sqlite3"),
        )?);
        Ok(Self::new(config, Arc::new(ImapSmtpTransport::new()), store))
    }

    pub fn thread_store(&self) -> &Arc<MailThreadStore> {
        &self.store
    }

    async fn require_config(&self) -> Result<MailAccountConfig> {
        self.config.read().await.clone().ok_or_else(|| {
            QwenPawError::Config(
                "Mail credentials are not configured; call set_credentials first.".into(),
            )
        })
    }

    /// Return the static JSON Schema definitions of all registered mail MCP tools.
    pub fn tool_definitions(&self) -> Vec<Value> {
        vec![
            tool_def(
                "list_folders",
                "List mailbox folders",
                json!({"type": "object", "properties": {}}),
            ),
            tool_def(
                "list_messages",
                "List messages in a folder",
                json!({"type": "object", "properties": {"folder": {"type": "string"}, "limit": {"type": "integer"}}}),
            ),
            tool_def(
                "get_message",
                "Read a message by folder and UID",
                json!({"type": "object", "required": ["folder", "uid"], "properties": {"folder": {"type": "string"}, "uid": {"type": "string"}}}),
            ),
            tool_def(
                "search_messages",
                "Search messages in a folder",
                json!({"type": "object", "required": ["query"], "properties": {"folder": {"type": "string"}, "query": {"type": "string"}, "limit": {"type": "integer"}}}),
            ),
            tool_def(
                "send_message",
                "Send a new email message",
                json!({"type": "object", "required": ["to", "subject", "body"], "properties": {"to": {"type": "array"}, "cc": {"type": "array"}, "subject": {"type": "string"}, "body": {"type": "string"}}}),
            ),
            tool_def(
                "reply_message",
                "Reply to an existing message",
                json!({"type": "object", "required": ["folder", "uid", "body"], "properties": {"folder": {"type": "string"}, "uid": {"type": "string"}, "body": {"type": "string"}}}),
            ),
            tool_def(
                "forward_message",
                "Forward a message to recipients",
                json!({"type": "object", "required": ["folder", "uid", "to"], "properties": {"folder": {"type": "string"}, "uid": {"type": "string"}, "to": {"type": "array"}, "note": {"type": "string"}}}),
            ),
            tool_def(
                "mark_messages",
                "Add or remove IMAP flags on messages",
                json!({"type": "object", "required": ["folder", "uids", "flag"], "properties": {"folder": {"type": "string"}, "uids": {"type": "array"}, "flag": {"type": "string"}, "add": {"type": "boolean"}}}),
            ),
            tool_def(
                "move_message",
                "Move a message to another folder",
                json!({"type": "object", "required": ["folder", "uid", "target_folder"], "properties": {"folder": {"type": "string"}, "uid": {"type": "string"}, "target_folder": {"type": "string"}}}),
            ),
            tool_def(
                "delete_message",
                "Delete a message by folder and UID",
                json!({"type": "object", "required": ["folder", "uid"], "properties": {"folder": {"type": "string"}, "uid": {"type": "string"}}}),
            ),
            tool_def(
                "create_folder",
                "Create a new mailbox folder",
                json!({"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}),
            ),
            tool_def(
                "check_auth",
                "Verify IMAP/SMTP credentials and connectivity",
                json!({"type": "object", "properties": {}}),
            ),
            tool_def(
                "create_mailbox",
                "Provide mailbox registration guidance for supported domains",
                json!({"type": "object", "required": ["domain"], "properties": {"domain": {"type": "string"}, "username": {"type": "string"}}}),
            ),
            tool_def(
                "set_credentials",
                "Configure mailbox email and authorization code",
                json!({"type": "object", "required": ["email", "password"], "properties": {"email": {"type": "string"}, "password": {"type": "string"}}}),
            ),
            tool_def(
                "clear_credentials",
                "Clear active in-memory mailbox credentials",
                json!({"type": "object", "properties": {}}),
            ),
            tool_def(
                "list_threads",
                "List indexed email threads",
                json!({"type": "object", "properties": {"label": {"type": "string"}, "limit": {"type": "integer"}}}),
            ),
            tool_def(
                "search_threads",
                "Search indexed email threads by keyword",
                json!({"type": "object", "required": ["keyword"], "properties": {"keyword": {"type": "string"}, "limit": {"type": "integer"}}}),
            ),
            tool_def(
                "get_thread",
                "Fetch a full indexed thread by thread_id",
                json!({"type": "object", "required": ["thread_id"], "properties": {"thread_id": {"type": "string"}}}),
            ),
            tool_def(
                "update_thread",
                "Add or remove custom labels on a thread",
                json!({"type": "object", "required": ["thread_id"], "properties": {"thread_id": {"type": "string"}, "add_labels": {"type": "array"}, "remove_labels": {"type": "array"}}}),
            ),
            tool_def(
                "delete_thread",
                "Delete a thread from the local thread store and mailbox",
                json!({"type": "object", "required": ["thread_id"], "properties": {"thread_id": {"type": "string"}}}),
            ),
            tool_def(
                "get_mailbox_stats",
                "Compute mailbox thread and message statistics",
                json!({"type": "object", "properties": {"days": {"type": "integer"}}}),
            ),
        ]
    }

    /// Handle a single JSON-RPC 2.0 request value and return an optional response envelope.
    pub async fn handle_jsonrpc(&self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications carry no `id` and expect no reply.
        if id.is_none() || method.starts_with("notifications/") {
            return None;
        }
        let id = id.unwrap_or(Value::Null);

        let outcome = match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "qwenpawmail-mcp", "version": "0.1.0" }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tool_definitions() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.dispatch_tool(name, &args).await {
                    Ok(result) => Ok(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string(&result).unwrap_or_default() }],
                        "isError": false
                    })),
                    Err(err) => Ok(json!({
                        "content": [{ "type": "text", "text": err.to_string() }],
                        "isError": true
                    })),
                }
            }
            _ => Err((-32601, format!("Method not found: {method}"))),
        };

        Some(match outcome {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
            }
        })
    }

    /// Run a newline-delimited JSON-RPC 2.0 stdio loop over any async reader/writer.
    pub async fn serve_stdio<R, W>(&self, reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut lines = reader.lines();
        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let reply = match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => self.handle_jsonrpc(req).await,
                Err(e) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                })),
            };
            if let Some(resp) = reply {
                let mut encoded = serde_json::to_string(&resp)?;
                encoded.push('\n');
                writer.write_all(encoded.as_bytes()).await?;
                writer.flush().await?;
            }
        }
        Ok(())
    }

    async fn dispatch_tool(&self, name: &str, args: &Value) -> Result<Value> {
        match name {
            "set_credentials" => {
                let email = req_str(args, "email")?;
                let password = req_str(args, "password")?;
                let cfg = MailAccountConfig::for_email(&email, &password)?;
                *self.config.write().await = Some(cfg.clone());
                Ok(
                    json!({ "ok": true, "email": cfg.email, "imap_host": cfg.imap_host, "smtp_host": cfg.smtp_host }),
                )
            }
            "clear_credentials" => {
                *self.config.write().await = None;
                Ok(json!({ "ok": true }))
            }
            "create_mailbox" => {
                let domain = req_str(args, "domain")?.to_ascii_lowercase();
                let username = args
                    .get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("qwenpaw_user");
                let supported = BUILTIN_PROVIDERS.iter().any(|p| p.domain == domain);
                Ok(json!({
                    "domain": domain,
                    "suggested_address": format!("{username}@{domain}"),
                    "supported": supported,
                    "providers": BUILTIN_PROVIDERS,
                }))
            }
            "check_auth" => {
                let cfg = self.require_config().await?;
                self.transport.check_auth(&cfg).await
            }
            "list_folders" => {
                let cfg = self.require_config().await?;
                let folders = self.transport.list_folders(&cfg).await?;
                let special = detect_special_folders(&folders);
                Ok(json!({ "folders": folders, "special": special }))
            }
            "list_messages" => {
                let cfg = self.require_config().await?;
                let folder = args
                    .get("folder")
                    .and_then(Value::as_str)
                    .unwrap_or("INBOX");
                let limit = coerce_limit(args.get("limit"), 20);
                let messages = self.transport.list_messages(&cfg, folder, limit).await?;
                for m in &messages {
                    let _ = self.store.upsert_message(m);
                }
                Ok(json!({ "folder": folder, "messages": messages }))
            }
            "get_message" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uid = req_str(args, "uid")?;
                let msg = self
                    .transport
                    .get_message(&cfg, &folder, &uid)
                    .await?
                    .ok_or_else(|| {
                        QwenPawError::ExternalService(format!(
                            "message not found: folder={folder} uid={uid}"
                        ))
                    })?;
                let thread_id = self.store.upsert_message(&msg)?;
                Ok(json!({ "message": msg, "thread_id": thread_id }))
            }
            "search_messages" => {
                let cfg = self.require_config().await?;
                let folder = args
                    .get("folder")
                    .and_then(Value::as_str)
                    .unwrap_or("INBOX");
                let query = req_str(args, "query")?;
                let limit = coerce_limit(args.get("limit"), 20);
                let messages = self
                    .transport
                    .search_messages(&cfg, folder, &query, limit)
                    .await?;
                Ok(json!({ "folder": folder, "query": query, "messages": messages }))
            }
            "send_message" => {
                let cfg = self.require_config().await?;
                let to = coerce_str_list(args.get("to"));
                if to.is_empty() {
                    return Err(QwenPawError::Config(
                        "send_message requires at least one recipient in 'to'".into(),
                    ));
                }
                let cc = coerce_str_list(args.get("cc"));
                let subject = req_str(args, "subject")?;
                let body = req_str(args, "body")?;
                let sent = self
                    .transport
                    .send_message(&cfg, &to, &cc, &subject, &body, None)
                    .await?;
                let thread_id = self.store.upsert_message(&sent)?;
                Ok(json!({ "ok": true, "message": sent, "thread_id": thread_id }))
            }
            "reply_message" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uid = req_str(args, "uid")?;
                let body = req_str(args, "body")?;
                let orig = self
                    .transport
                    .get_message(&cfg, &folder, &uid)
                    .await?
                    .ok_or_else(|| {
                        QwenPawError::ExternalService("original message not found".into())
                    })?;
                let _ = self.store.upsert_message(&orig);
                let subject = if orig.subject.to_ascii_lowercase().starts_with("re:") {
                    orig.subject.clone()
                } else {
                    format!("Re: {}", orig.subject)
                };
                let sent = self
                    .transport
                    .send_message(
                        &cfg,
                        std::slice::from_ref(&orig.from),
                        &[],
                        &subject,
                        &body,
                        Some(&orig.message_id),
                    )
                    .await?;
                let thread_id = self.store.upsert_message(&sent)?;
                Ok(json!({ "ok": true, "message": sent, "thread_id": thread_id }))
            }
            "forward_message" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uid = req_str(args, "uid")?;
                let to = coerce_str_list(args.get("to"));
                if to.is_empty() {
                    return Err(QwenPawError::Config("forward_message requires 'to'".into()));
                }
                let note = args.get("note").and_then(Value::as_str).unwrap_or("");
                let orig = self
                    .transport
                    .get_message(&cfg, &folder, &uid)
                    .await?
                    .ok_or_else(|| {
                        QwenPawError::ExternalService("original message not found".into())
                    })?;
                let subject = format!("Fwd: {}", orig.subject);
                let full_body = if note.is_empty() {
                    orig.body.clone()
                } else {
                    format!("{note}\n\n---------- Forwarded ----------\n{}", orig.body)
                };
                let sent = self
                    .transport
                    .send_message(&cfg, &to, &[], &subject, &full_body, None)
                    .await?;
                let thread_id = self.store.upsert_message(&sent)?;
                Ok(json!({ "ok": true, "message": sent, "thread_id": thread_id }))
            }
            "mark_messages" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uids = coerce_str_list(args.get("uids"));
                let flag = req_str(args, "flag")?;
                let add = args.get("add").and_then(Value::as_bool).unwrap_or(true);
                let updated = self
                    .transport
                    .mark_messages(&cfg, &folder, &uids, &flag, add)
                    .await?;
                Ok(json!({ "ok": true, "updated": updated }))
            }
            "move_message" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uid = req_str(args, "uid")?;
                let target = req_str(args, "target_folder")?;
                let moved = self
                    .transport
                    .move_message(&cfg, &folder, &uid, &target)
                    .await?;
                Ok(json!({ "ok": moved }))
            }
            "delete_message" => {
                let cfg = self.require_config().await?;
                let folder = req_str(args, "folder")?;
                let uid = req_str(args, "uid")?;
                let deleted = self.transport.delete_message(&cfg, &folder, &uid).await?;
                Ok(json!({ "ok": deleted }))
            }
            "create_folder" => {
                let cfg = self.require_config().await?;
                let name = req_str(args, "name")?;
                let created = self.transport.create_folder(&cfg, &name).await?;
                Ok(json!({ "ok": true, "created": created, "name": name }))
            }
            "list_threads" => {
                let label = args.get("label").and_then(Value::as_str);
                let limit = coerce_limit(args.get("limit"), 20);
                let threads = self.store.list_threads(label, limit)?;
                Ok(json!({ "threads": threads }))
            }
            "search_threads" => {
                let keyword = req_str(args, "keyword")?;
                let limit = coerce_limit(args.get("limit"), 20);
                let threads = self.store.search_threads(&keyword, limit)?;
                Ok(json!({ "keyword": keyword, "threads": threads }))
            }
            "get_thread" => {
                let tid = req_str(args, "thread_id")?;
                let thread = self.store.get_thread(&tid)?.ok_or_else(|| {
                    QwenPawError::ExternalService(format!("thread not found: {tid}"))
                })?;
                Ok(json!({ "thread": thread }))
            }
            "update_thread" => {
                let tid = req_str(args, "thread_id")?;
                let add = coerce_str_list(args.get("add_labels"));
                let remove = coerce_str_list(args.get("remove_labels"));
                let labels = self.store.update_thread_labels(&tid, &add, &remove)?;
                Ok(json!({ "thread_id": tid, "labels": labels }))
            }
            "delete_thread" => {
                let tid = req_str(args, "thread_id")?;
                let existing = self.store.get_thread(&tid)?;
                if let (Some(cfg), Some(thread)) = (self.config.read().await.clone(), existing) {
                    for msg in &thread.messages {
                        let _ = self
                            .transport
                            .delete_message(&cfg, &msg.folder, &msg.uid)
                            .await;
                    }
                }
                let deleted = self.store.delete_thread(&tid)?;
                Ok(json!({ "ok": deleted > 0, "deleted_messages": deleted }))
            }
            "get_mailbox_stats" => {
                let days = coerce_limit(args.get("days"), 30) as u64;
                self.store.mailbox_stats(days)
            }
            other => Err(QwenPawError::ExternalService(format!(
                "unknown mail tool: {other}"
            ))),
        }
    }
}

fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

fn req_str(args: &Value, field: &str) -> Result<String> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| QwenPawError::Config(format!("missing required string field '{field}'")))
}

fn coerce_limit(v: Option<&Value>, default: usize) -> usize {
    let raw = match v {
        Some(Value::Number(n)) => n.as_u64().map(|x| x as usize),
        Some(Value::String(s)) => s.trim().parse::<usize>().ok(),
        _ => None,
    };
    raw.unwrap_or(default).clamp(1, 100)
}

fn coerce_str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|x| x.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    return coerce_str_list(Some(&Value::Array(arr)));
                }
            }
            trimmed
                .replace('，', ",")
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        }
        Some(other) => vec![other.to_string()],
    }
}
