//! Canonical transcript store, runtime snapshot persistence, and steer queue
//! matching `app/chats/transcript_schema.py`, `transcript_models.py`, and `steer_store.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use qwenpaw_types::{
    Message, QwenPawError, Result, Role, RuntimeSnapshot, TranscriptCursor, TranscriptPage,
    TranscriptUserMessage, TranscriptUserMessagePage,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::event_store::{
    sha256_hex, sqlite_err, validate_database as validate_event_db, APPLICATION_ID,
    EVENT_SCHEMA_SQL, SCHEMA_VERSION,
};

const TRANSCRIPT_TABLES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS transcript_sessions (
    session_id       TEXT PRIMARY KEY,
    storage_id       TEXT NOT NULL UNIQUE,
    user_id          TEXT NOT NULL,
    channel          TEXT NOT NULL,
    next_turn_seq    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS transcript_turns (
    session_id       TEXT NOT NULL,
    turn_seq         INTEGER NOT NULL,
    turn_id          TEXT NOT NULL,
    status           TEXT NOT NULL
                     CHECK(status IN ('running', 'completed', 'failed', 'cancelled')),
    error_json       TEXT,
    replaces_turn_id TEXT,
    created_at       TEXT NOT NULL,
    finished_at      TEXT,
    PRIMARY KEY(session_id, turn_seq),
    UNIQUE(session_id, turn_id),
    FOREIGN KEY(session_id) REFERENCES transcript_sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transcript_messages (
    session_id          TEXT NOT NULL,
    turn_id             TEXT NOT NULL,
    message_id          TEXT NOT NULL,
    ordinal             INTEGER NOT NULL CHECK(ordinal >= 0),
    role                TEXT NOT NULL,
    envelope_json       TEXT NOT NULL CHECK(
        json_valid(envelope_json) AND
        json_type(envelope_json, '$.content') IS NULL
    ),
    client_message_id   TEXT,
    superseded_at       TEXT,
    created_at          TEXT NOT NULL,
    finished_at         TEXT,
    PRIMARY KEY(session_id, message_id),
    UNIQUE(session_id, turn_id, ordinal),
    FOREIGN KEY(session_id, turn_id)
        REFERENCES transcript_turns(session_id, turn_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS transcript_messages_client
    ON transcript_messages(session_id, client_message_id, created_at DESC);

CREATE TABLE IF NOT EXISTS session_runtime (
    session_id          TEXT PRIMARY KEY,
    context_generation  INTEGER NOT NULL DEFAULT 0,
    state_json          TEXT NOT NULL,
    current_usage_json  TEXT,
    updated_at          TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES transcript_sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transcript_blocks (
    session_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    block_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    kind TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    version INTEGER NOT NULL CHECK(version > 0),
    PRIMARY KEY(session_id, block_id),
    UNIQUE(session_id, message_id, ordinal),
    FOREIGN KEY(session_id, message_id)
        REFERENCES transcript_messages(session_id, message_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS context_nodes (
    node_hash TEXT PRIMARY KEY NOT NULL,
    parent_node_hash TEXT REFERENCES context_nodes(node_hash),
    item_hash TEXT NOT NULL REFERENCES content_objects(content_hash),
    length INTEGER NOT NULL CHECK(length > 0)
);

CREATE TABLE IF NOT EXISTS context_revisions (
    session_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    parent_revision_id TEXT,
    anchor_turn_id TEXT,
    kind TEXT NOT NULL CHECK(kind IN (
        'turn_commit', 'snapshot', 'usage_update', 'state_update',
        'clear', 'restore', 'migration_anchor', 'migration_approximate'
    )),
    context_generation INTEGER NOT NULL,
    current_usage_json TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(session_id, revision_id),
    FOREIGN KEY(session_id) REFERENCES transcript_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY(session_id, parent_revision_id)
        REFERENCES context_revisions(session_id, revision_id)
);

CREATE INDEX IF NOT EXISTS context_revisions_turn
    ON context_revisions(session_id, anchor_turn_id);

CREATE TABLE IF NOT EXISTS revision_components (
    session_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    component_key TEXT NOT NULL,
    content_hash TEXT NOT NULL REFERENCES content_objects(content_hash),
    PRIMARY KEY(session_id, revision_id, component_key),
    FOREIGN KEY(session_id, revision_id)
        REFERENCES context_revisions(session_id, revision_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS current_context_revision (
    session_id TEXT PRIMARY KEY NOT NULL,
    revision_id TEXT NOT NULL,
    FOREIGN KEY(session_id, revision_id)
        REFERENCES context_revisions(session_id, revision_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS turn_context_revision (
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    PRIMARY KEY(session_id, turn_id),
    FOREIGN KEY(session_id, turn_id)
        REFERENCES transcript_turns(session_id, turn_id) ON DELETE CASCADE,
    FOREIGN KEY(session_id, revision_id)
        REFERENCES context_revisions(session_id, revision_id)
);

CREATE TABLE IF NOT EXISTS projection_turn_usage (
    session_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    usage_json TEXT NOT NULL CHECK(json_valid(usage_json)),
    event_seq INTEGER NOT NULL REFERENCES event_log(seq),
    PRIMARY KEY(session_id, turn_id),
    FOREIGN KEY(session_id, turn_id)
        REFERENCES transcript_turns(session_id, turn_id) ON DELETE CASCADE
);

CREATE VIEW IF NOT EXISTS transcript_message_payloads AS
SELECT m.*, json_set(m.envelope_json, '$.content', json((
    SELECT COALESCE(json_group_array(json(payload_json)), '[]')
    FROM (
        SELECT b.payload_json FROM transcript_blocks b
        WHERE b.session_id = m.session_id AND b.message_id = m.message_id
        ORDER BY b.ordinal
    )
))) AS payload_json
FROM transcript_messages m;

CREATE TABLE IF NOT EXISTS steer_entries (
    steer_id           TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL,
    turn_id            TEXT NOT NULL,
    client_message_id  TEXT NOT NULL,
    content_json       TEXT NOT NULL CHECK(json_valid(content_json)),
    status             TEXT NOT NULL CHECK(status IN ('pending', 'applied', 'failed', 'cancelled')),
    reason             TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE(session_id, client_message_id)
);

CREATE INDEX IF NOT EXISTS steer_entries_session_turn
    ON steer_entries(session_id, turn_id, created_at);
"#;

/// Status of one conversation turn in `transcript_turns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TurnStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Lifecycle state for a mid-turn user steer message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteerStatus {
    Pending,
    Applied,
    Failed,
    Cancelled,
}

impl SteerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn from_str(raw: &str) -> Self {
        match raw {
            "applied" => Self::Applied,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Pending,
        }
    }
}

/// One persisted mid-turn steer entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteerEntry {
    pub steer_id: String,
    pub session_id: String,
    pub turn_id: String,
    pub client_message_id: String,
    pub content: Vec<Value>,
    pub status: SteerStatus,
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Validate that a SQLite database contains both the canonical event store and transcript tables.
pub fn validate_transcript_database(conn: &Connection) -> Result<()> {
    validate_event_db(conn)?;
    conn.execute_batch(
        "SELECT s.storage_id, m.envelope_json, b.payload_json, b.version, \
                o.codec, n.node_hash, c.component_key, u.event_seq \
         FROM transcript_sessions s, transcript_messages m, \
              transcript_blocks b, content_objects o, context_nodes n, \
              revision_components c, projection_turn_usage u LIMIT 0;",
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Initialize an empty SQLite database with the full canonical transcript schema.
pub fn initialize_transcript_database(conn: &Connection) -> Result<()> {
    let existing: Option<i32> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_err)?;
    if existing.is_none() {
        let script = format!(
            "BEGIN IMMEDIATE;\n{EVENT_SCHEMA_SQL}\n{TRANSCRIPT_TABLES_SQL}\nPRAGMA application_id = {APPLICATION_ID};\nPRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
        );
        conn.execute_batch(&script).map_err(sqlite_err)?;
    } else {
        // Ensure steer_entries table exists if opening a database initialized purely by Python.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS steer_entries ( \
                steer_id TEXT PRIMARY KEY, \
                session_id TEXT NOT NULL, \
                turn_id TEXT NOT NULL, \
                client_message_id TEXT NOT NULL, \
                content_json TEXT NOT NULL CHECK(json_valid(content_json)), \
                status TEXT NOT NULL CHECK(status IN ('pending', 'applied', 'failed', 'cancelled')), \
                reason TEXT, \
                created_at TEXT NOT NULL, \
                updated_at TEXT NOT NULL, \
                UNIQUE(session_id, client_message_id) \
             );",
        )
        .map_err(sqlite_err)?;
    }
    validate_transcript_database(conn)
}

/// SQLite-backed conversation transcript, runtime snapshot, and steer store.
pub struct TranscriptStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for TranscriptStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TranscriptStore")
            .field("path", &self.path)
            .finish()
    }
}

impl TranscriptStore {
    /// Open or initialize a canonical transcript SQLite database at `path`.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path).map_err(sqlite_err)?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(sqlite_err)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(sqlite_err)?;
        initialize_transcript_database(&conn)?;
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(sqlite_err)?;
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    /// Physical database file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Register or verify a session row in `transcript_sessions`.
    pub fn ensure_session(
        &self,
        session_id: &str,
        storage_id: &str,
        user_id: &str,
        channel: &str,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO transcript_sessions (session_id, storage_id, user_id, channel, next_turn_seq) \
             VALUES (?1, ?2, ?3, ?4, 1)",
            params![session_id, storage_id, user_id, channel],
        )
        .map_err(sqlite_err)?;
        Ok(())
    }

    /// Start a new conversation turn, returning the allocated monotonic `turn_seq`.
    pub fn begin_turn(
        &self,
        session_id: &str,
        turn_id: &str,
        replaces_turn_id: Option<&str>,
    ) -> Result<i64> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let tx = conn.transaction().map_err(sqlite_err)?;
        let turn_seq: i64 = tx
            .query_row(
                "SELECT next_turn_seq FROM transcript_sessions WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?
            .ok_or_else(|| QwenPawError::NotFound(format!("session '{session_id}' not found")))?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO transcript_turns \
             (session_id, turn_seq, turn_id, status, error_json, replaces_turn_id, created_at, finished_at) \
             VALUES (?1, ?2, ?3, 'running', NULL, ?4, ?5, NULL)",
            params![session_id, turn_seq, turn_id, replaces_turn_id, now],
        )
        .map_err(sqlite_err)?;
        tx.execute(
            "UPDATE transcript_sessions SET next_turn_seq = ?1 WHERE session_id = ?2",
            params![turn_seq + 1, session_id],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(turn_seq)
    }

    /// Mark an existing turn as completed, failed, or cancelled.
    pub fn finish_turn(
        &self,
        session_id: &str,
        turn_id: &str,
        status: TurnStatus,
        error_json: Option<&str>,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let now = Utc::now().to_rfc3339();
        let updated = conn
            .execute(
                "UPDATE transcript_turns SET status = ?1, error_json = ?2, finished_at = ?3 \
                 WHERE session_id = ?4 AND turn_id = ?5",
                params![status.as_str(), error_json, now, session_id, turn_id],
            )
            .map_err(sqlite_err)?;
        if updated == 0 {
            return Err(QwenPawError::NotFound(format!(
                "turn '{turn_id}' not found in session '{session_id}'"
            )));
        }
        Ok(())
    }

    /// Append a message envelope + content blocks into `transcript_messages` and `transcript_blocks`.
    /// Returns the assigned `(turn_seq, ordinal)`.
    pub fn append_message(
        &self,
        session_id: &str,
        turn_id: &str,
        message: &Message,
        client_message_id: Option<&str>,
    ) -> Result<(i64, i64)> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let tx = conn.transaction().map_err(sqlite_err)?;

        let turn_seq: i64 = tx
            .query_row(
                "SELECT turn_seq FROM transcript_turns WHERE session_id = ?1 AND turn_id = ?2",
                params![session_id, turn_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_err)?
            .ok_or_else(|| QwenPawError::NotFound(format!("turn '{turn_id}' not found")))?;

        let next_ordinal: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(ordinal) + 1, 0) FROM transcript_messages \
                 WHERE session_id = ?1 AND turn_id = ?2",
                params![session_id, turn_id],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;

        let mut env_val = serde_json::to_value(message)?;
        let content_blocks: Vec<Value> = env_val
            .as_object_mut()
            .and_then(|obj| obj.remove("content"))
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let envelope_json = serde_json::to_string(&env_val)?;
        let role_str = match message.role {
            Some(Role::User) => "user",
            Some(Role::Assistant) => "assistant",
            Some(Role::System) => "system",
            Some(Role::Tool) => "tool",
            None => "assistant",
        };
        let now = Utc::now().to_rfc3339();

        tx.execute(
            "INSERT INTO transcript_messages \
             (session_id, turn_id, message_id, ordinal, role, envelope_json, client_message_id, \
              superseded_at, created_at, finished_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?8)",
            params![
                session_id,
                turn_id,
                message.id,
                next_ordinal,
                role_str,
                envelope_json,
                client_message_id,
                now
            ],
        )
        .map_err(sqlite_err)?;

        for (idx, block) in content_blocks.iter().enumerate() {
            let block_json = serde_json::to_string(block)?;
            let content_hash = sha256_hex(block_json.as_bytes());
            let kind = block
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("data")
                .to_string();
            let block_id = format!("{}:{idx}", message.id);
            tx.execute(
                "INSERT INTO transcript_blocks \
                 (session_id, message_id, block_id, ordinal, kind, content_hash, payload_json, byte_length, version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
                params![
                    session_id,
                    message.id,
                    block_id,
                    idx as i64,
                    kind,
                    content_hash,
                    block_json,
                    block_json.len() as i64
                ],
            )
            .map_err(sqlite_err)?;
        }

        tx.commit().map_err(sqlite_err)?;
        Ok((turn_seq, next_ordinal))
    }

    /// Read a chronological page of messages before an optional exclusive [`TranscriptCursor`].
    pub fn page_messages(
        &self,
        session_id: &str,
        before: Option<&TranscriptCursor>,
        limit: usize,
    ) -> Result<TranscriptPage> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;

        let snapshot_turn_seq: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(turn_seq), 0) FROM transcript_turns WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        let snapshot_event_seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| {
                r.get(0)
            })
            .map_err(sqlite_err)?;

        let fetch_limit = limit.saturating_add(1) as i64;
        let mut rows_vec: Vec<(i64, i64, String)> = Vec::new();
        if let Some(cur) = before {
            let mut stmt = conn
                .prepare(
                    "SELECT t.turn_seq, p.ordinal, p.payload_json \
                     FROM transcript_message_payloads p \
                     JOIN transcript_turns t ON t.session_id = p.session_id AND t.turn_id = p.turn_id \
                     WHERE p.session_id = ?1 AND p.superseded_at IS NULL \
                       AND (t.turn_seq < ?2 OR (t.turn_seq = ?2 AND p.ordinal < ?3)) \
                     ORDER BY t.turn_seq DESC, p.ordinal DESC \
                     LIMIT ?4",
                )
                .map_err(sqlite_err)?;
            let mapped = stmt
                .query_map(
                    params![session_id, cur.turn_seq, cur.ordinal, fetch_limit],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(sqlite_err)?;
            for item in mapped {
                rows_vec.push(item.map_err(sqlite_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT t.turn_seq, p.ordinal, p.payload_json \
                     FROM transcript_message_payloads p \
                     JOIN transcript_turns t ON t.session_id = p.session_id AND t.turn_id = p.turn_id \
                     WHERE p.session_id = ?1 AND p.superseded_at IS NULL \
                     ORDER BY t.turn_seq DESC, p.ordinal DESC \
                     LIMIT ?2",
                )
                .map_err(sqlite_err)?;
            let mapped = stmt
                .query_map(params![session_id, fetch_limit], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map_err(sqlite_err)?;
            for item in mapped {
                rows_vec.push(item.map_err(sqlite_err)?);
            }
        }

        let has_more = rows_vec.len() > limit;
        if has_more {
            rows_vec.truncate(limit);
        }
        rows_vec.reverse();

        let next_before = if has_more {
            rows_vec
                .first()
                .map(|(turn_seq, ordinal, _)| TranscriptCursor {
                    turn_seq: *turn_seq,
                    ordinal: *ordinal,
                    content_before: 0,
                    text_before: 0,
                    snapshot_turn_seq: Some(snapshot_turn_seq),
                    snapshot_event_seq: Some(snapshot_event_seq),
                })
        } else {
            None
        };

        let mut messages = Vec::with_capacity(rows_vec.len());
        for (_, _, payload_json) in rows_vec {
            let msg: Message = serde_json::from_str(&payload_json)?;
            messages.push(msg);
        }

        Ok(TranscriptPage {
            messages,
            next_before,
            has_more,
            snapshot_turn_seq,
            snapshot_event_seq,
        })
    }

    /// Read a lightweight chronological page of user messages for navigation.
    pub fn page_user_messages(
        &self,
        session_id: &str,
        before: Option<&TranscriptCursor>,
        limit: usize,
    ) -> Result<TranscriptUserMessagePage> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;

        let snapshot_turn_seq: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(turn_seq), 0) FROM transcript_turns WHERE session_id = ?1",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        let snapshot_event_seq: i64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM event_log", [], |r| {
                r.get(0)
            })
            .map_err(sqlite_err)?;
        let total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM transcript_messages \
                 WHERE session_id = ?1 AND role = 'user' AND superseded_at IS NULL",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;

        let fetch_limit = limit.saturating_add(1) as i64;
        let mut rows_vec: Vec<(i64, i64, String, Option<String>, String, String)> = Vec::new();
        if let Some(cur) = before {
            let mut stmt = conn
                .prepare(
                    "SELECT t.turn_seq, p.ordinal, p.message_id, p.client_message_id, p.created_at, p.payload_json \
                     FROM transcript_message_payloads p \
                     JOIN transcript_turns t ON t.session_id = p.session_id AND t.turn_id = p.turn_id \
                     WHERE p.session_id = ?1 AND p.role = 'user' AND p.superseded_at IS NULL \
                       AND (t.turn_seq < ?2 OR (t.turn_seq = ?2 AND p.ordinal < ?3)) \
                     ORDER BY t.turn_seq DESC, p.ordinal DESC \
                     LIMIT ?4",
                )
                .map_err(sqlite_err)?;
            let mapped = stmt
                .query_map(
                    params![session_id, cur.turn_seq, cur.ordinal, fetch_limit],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .map_err(sqlite_err)?;
            for item in mapped {
                rows_vec.push(item.map_err(sqlite_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT t.turn_seq, p.ordinal, p.message_id, p.client_message_id, p.created_at, p.payload_json \
                     FROM transcript_message_payloads p \
                     JOIN transcript_turns t ON t.session_id = p.session_id AND t.turn_id = p.turn_id \
                     WHERE p.session_id = ?1 AND p.role = 'user' AND p.superseded_at IS NULL \
                     ORDER BY t.turn_seq DESC, p.ordinal DESC \
                     LIMIT ?2",
                )
                .map_err(sqlite_err)?;
            let mapped = stmt
                .query_map(params![session_id, fetch_limit], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })
                .map_err(sqlite_err)?;
            for item in mapped {
                rows_vec.push(item.map_err(sqlite_err)?);
            }
        }

        let has_more = rows_vec.len() > limit;
        if has_more {
            rows_vec.truncate(limit);
        }
        rows_vec.reverse();

        let next_before = if has_more {
            rows_vec
                .first()
                .map(|(turn_seq, ordinal, ..)| TranscriptCursor {
                    turn_seq: *turn_seq,
                    ordinal: *ordinal,
                    content_before: 0,
                    text_before: 0,
                    snapshot_turn_seq: Some(snapshot_turn_seq),
                    snapshot_event_seq: Some(snapshot_event_seq),
                })
        } else {
            None
        };

        let mut items = Vec::with_capacity(rows_vec.len());
        for (turn_seq, ordinal, message_id, client_message_id, created_at, payload_json) in rows_vec
        {
            let msg: Message = serde_json::from_str(&payload_json)?;
            let preview: String = msg.text_content().chars().take(160).collect();
            items.push(TranscriptUserMessage {
                message_id,
                preview,
                created_at,
                anchor: TranscriptCursor {
                    turn_seq,
                    ordinal,
                    content_before: 0,
                    text_before: 0,
                    snapshot_turn_seq: Some(snapshot_turn_seq),
                    snapshot_event_seq: Some(snapshot_event_seq),
                },
                client_message_id,
            });
        }

        Ok(TranscriptUserMessagePage {
            items,
            next_before,
            has_more,
            snapshot_turn_seq,
            total: usize::try_from(total.max(0)).unwrap_or(0),
            snapshot_event_seq,
        })
    }

    /// Persist a [`RuntimeSnapshot`] for `session_id` into `session_runtime`.
    pub fn save_runtime_snapshot(
        &self,
        session_id: &str,
        snapshot: &RuntimeSnapshot,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let state_json = serde_json::to_string(&snapshot.state)?;
        let usage_json = snapshot
            .current_usage
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO session_runtime (session_id, context_generation, state_json, current_usage_json, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(session_id) DO UPDATE SET \
               context_generation = excluded.context_generation, \
               state_json = excluded.state_json, \
               current_usage_json = excluded.current_usage_json, \
               updated_at = excluded.updated_at",
            params![
                session_id,
                snapshot.context_generation as i64,
                state_json,
                usage_json,
                now
            ],
        )
        .map_err(sqlite_err)?;
        Ok(())
    }

    /// Load the latest [`RuntimeSnapshot`] for `session_id`, if present.
    pub fn load_runtime_snapshot(&self, session_id: &str) -> Result<Option<RuntimeSnapshot>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let row: Option<(i64, String, Option<String>)> = conn
            .query_row(
                "SELECT context_generation, state_json, current_usage_json \
                 FROM session_runtime WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sqlite_err)?;
        match row {
            None => Ok(None),
            Some((gen_val, state_json, usage_json)) => {
                let state: BTreeMap<String, Value> = serde_json::from_str(&state_json)?;
                let current_usage: Option<BTreeMap<String, Value>> = usage_json
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()?;
                Ok(Some(RuntimeSnapshot {
                    state,
                    context_generation: u64::try_from(gen_val.max(0)).unwrap_or(0),
                    current_usage,
                }))
            }
        }
    }

    /// Return a [`SteerStore`] handle backed by this transcript database.
    pub fn steers(&self) -> SteerStore<'_> {
        SteerStore { store: self }
    }
}

/// View over mid-turn steer entries stored alongside a [`TranscriptStore`].
pub struct SteerStore<'a> {
    store: &'a TranscriptStore,
}

impl<'a> SteerStore<'a> {
    /// Accept a new mid-turn steer entry idempotently on `(session_id, client_message_id)`.
    pub fn accept_steer(
        &self,
        session_id: &str,
        turn_id: &str,
        client_message_id: &str,
        content: Vec<Value>,
    ) -> Result<SteerEntry> {
        let conn = self
            .store
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        if let Some(existing) = conn
            .query_row(
                "SELECT steer_id, session_id, turn_id, client_message_id, content_json, status, reason, created_at, updated_at \
                 FROM steer_entries WHERE session_id = ?1 AND client_message_id = ?2",
                params![session_id, client_message_id],
                row_to_steer_entry,
            )
            .optional()
            .map_err(sqlite_err)?
        {
            return Ok(existing);
        }

        let steer_id = Uuid::new_v4().to_string();
        let content_json = serde_json::to_string(&content)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO steer_entries \
             (steer_id, session_id, turn_id, client_message_id, content_json, status, reason, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', NULL, ?6, ?6)",
            params![
                steer_id,
                session_id,
                turn_id,
                client_message_id,
                content_json,
                now
            ],
        )
        .map_err(sqlite_err)?;
        Ok(SteerEntry {
            steer_id,
            session_id: session_id.to_string(),
            turn_id: turn_id.to_string(),
            client_message_id: client_message_id.to_string(),
            content,
            status: SteerStatus::Pending,
            reason: None,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// List pending steer entries for `(session_id, turn_id)` in creation order.
    pub fn list_steers(&self, session_id: &str, turn_id: &str) -> Result<Vec<SteerEntry>> {
        let conn = self
            .store
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT steer_id, session_id, turn_id, client_message_id, content_json, status, reason, created_at, updated_at \
                 FROM steer_entries WHERE session_id = ?1 AND turn_id = ?2 AND status = 'pending' \
                 ORDER BY created_at ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id, turn_id], row_to_steer_entry)
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// List all steer entries (any status) recorded for `session_id`.
    pub fn history_steers(&self, session_id: &str) -> Result<Vec<SteerEntry>> {
        let conn = self
            .store
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT steer_id, session_id, turn_id, client_message_id, content_json, status, reason, created_at, updated_at \
                 FROM steer_entries WHERE session_id = ?1 ORDER BY created_at ASC",
            )
            .map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![session_id], row_to_steer_entry)
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// Mark specific pending steer IDs as `applied`. Returns number updated.
    pub fn apply_steers(&self, steer_ids: &[String]) -> Result<usize> {
        self.transition_steers(steer_ids, SteerStatus::Applied, None)
    }

    /// Mark specific pending steer IDs as `failed` with an optional `reason`.
    pub fn fail_steers(&self, steer_ids: &[String], reason: Option<&str>) -> Result<usize> {
        self.transition_steers(steer_ids, SteerStatus::Failed, reason)
    }

    /// Return `true` when `turn_id` has no unapplied (`pending`) steer entries blocking a fork.
    pub fn can_fork_turn(&self, session_id: &str, turn_id: &str) -> Result<bool> {
        let conn = self
            .store
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let pending_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM steer_entries \
                 WHERE session_id = ?1 AND turn_id = ?2 AND status = 'pending'",
                params![session_id, turn_id],
                |r| r.get(0),
            )
            .map_err(sqlite_err)?;
        Ok(pending_count == 0)
    }

    fn transition_steers(
        &self,
        steer_ids: &[String],
        status: SteerStatus,
        reason: Option<&str>,
    ) -> Result<usize> {
        if steer_ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .store
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("transcript mutex poisoned".to_string()))?;
        let tx = conn.transaction().map_err(sqlite_err)?;
        let now = Utc::now().to_rfc3339();
        let mut updated = 0usize;
        for id in steer_ids {
            updated += tx
                .execute(
                    "UPDATE steer_entries SET status = ?1, reason = ?2, updated_at = ?3 \
                     WHERE steer_id = ?4 AND status = 'pending'",
                    params![status.as_str(), reason, now, id],
                )
                .map_err(sqlite_err)?;
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(updated)
    }
}

fn row_to_steer_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<SteerEntry> {
    let content_json: String = row.get(4)?;
    let content: Vec<Value> = serde_json::from_str(&content_json).unwrap_or_default();
    let status_str: String = row.get(5)?;
    Ok(SteerEntry {
        steer_id: row.get(0)?,
        session_id: row.get(1)?,
        turn_id: row.get(2)?,
        client_message_id: row.get(3)?,
        content,
        status: SteerStatus::from_str(&status_str),
        reason: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}
