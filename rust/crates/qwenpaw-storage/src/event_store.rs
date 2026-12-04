//! Append-only SQLite conversation event store matching `app/chats/event_schema.py`
//! and `app/chats/event_store.py`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use qwenpaw_types::{QwenPawError, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// SQLite `PRAGMA application_id` (`"QPCE"` in ASCII), matching `event_schema.py`.
pub const APPLICATION_ID: i32 = 0x5150_4345;

/// SQLite `PRAGMA user_version`, matching `event_schema.py`.
pub const SCHEMA_VERSION: i32 = 1;

/// Exact DDL from `src/qwenpaw/app/chats/event_schema.py`.
pub const EVENT_SCHEMA_SQL: &str = r#"
CREATE TABLE event_log (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id         TEXT NOT NULL UNIQUE,
    event_type       TEXT NOT NULL,
    payload_version  INTEGER NOT NULL CHECK(payload_version > 0),
    turn_id          TEXT,
    message_id       TEXT,
    block_id         TEXT,
    payload_json     TEXT NOT NULL CHECK(json_valid(payload_json)),
    payload_hash     TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL UNIQUE,
    recorded_at      TEXT NOT NULL
);

CREATE INDEX event_log_turn ON event_log(turn_id, seq);
CREATE INDEX event_log_message ON event_log(message_id, seq);
CREATE INDEX event_log_type ON event_log(event_type, seq);

CREATE TABLE content_objects (
    content_hash  TEXT PRIMARY KEY,
    codec         TEXT NOT NULL,
    payload       BLOB NOT NULL,
    byte_length   INTEGER NOT NULL CHECK(byte_length >= 0)
);

CREATE TABLE projection_watermarks (
    projector_name     TEXT PRIMARY KEY,
    projector_version  INTEGER NOT NULL CHECK(projector_version > 0),
    last_event_seq     INTEGER NOT NULL CHECK(last_event_seq >= 0),
    updated_at         TEXT NOT NULL
);
"#;

const REQUIRED_TABLES: &[&str] = &["event_log", "content_objects", "projection_watermarks"];

/// One persisted row in `event_log`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub event_id: String,
    pub event_type: String,
    pub payload_version: i64,
    pub turn_id: Option<String>,
    pub message_id: Option<String>,
    pub block_id: Option<String>,
    pub payload: Value,
    pub payload_hash: String,
    pub idempotency_key: String,
    pub recorded_at: String,
}

/// Input parameters for appending a new event into `event_log`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewEvent {
    pub event_id: Option<String>,
    pub event_type: String,
    pub payload_version: i64,
    pub turn_id: Option<String>,
    pub message_id: Option<String>,
    pub block_id: Option<String>,
    pub payload: Value,
    pub idempotency_key: String,
    pub recorded_at: Option<String>,
}

impl NewEvent {
    /// Construct a `NewEvent` with `payload_version = 1` and automatic UUID event id.
    pub fn new(
        event_type: impl Into<String>,
        idempotency_key: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            event_id: None,
            event_type: event_type.into(),
            payload_version: 1,
            turn_id: None,
            message_id: None,
            block_id: None,
            payload,
            idempotency_key: idempotency_key.into(),
            recorded_at: None,
        }
    }
}

/// Content-addressed blob stored in `content_objects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentObject {
    pub content_hash: String,
    pub codec: String,
    pub payload: Vec<u8>,
    pub byte_length: usize,
}

/// Map a `rusqlite::Error` into `QwenPawError::Storage`.
pub(crate) fn sqlite_err(err: rusqlite::Error) -> QwenPawError {
    QwenPawError::Storage(format!("sqlite error: {err}"))
}

/// Compute SHA-256 hex digest of bytes.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn user_tables(conn: &Connection) -> Result<HashSet<String>> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(sqlite_err)?;
    let mut out = HashSet::new();
    for row in rows {
        out.insert(row.map_err(sqlite_err)?);
    }
    Ok(out)
}

/// Reject any SQLite database that does not match the exact fresh event-store format.
pub fn validate_database(conn: &Connection) -> Result<()> {
    let app_id: i32 = conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(sqlite_err)?;
    let version: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(sqlite_err)?;
    if app_id != APPLICATION_ID || version != SCHEMA_VERSION {
        return Err(QwenPawError::Validation(format!(
            "unsupported conversation event database (application_id=0x{app_id:08X}, user_version={version})"
        )));
    }
    let tables = user_tables(conn)?;
    for req in REQUIRED_TABLES {
        if !tables.contains(*req) {
            return Err(QwenPawError::Validation(format!(
                "incomplete conversation event database: missing table '{req}'"
            )));
        }
    }
    conn.execute_batch(
        "SELECT seq, event_id, event_type, payload_version, payload_json, \
                payload_hash, idempotency_key FROM event_log LIMIT 0; \
         SELECT content_hash, codec, payload, byte_length FROM content_objects LIMIT 0;",
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Initialize an empty SQLite database with the canonical event-store schema, then validate it.
pub fn initialize_database(conn: &Connection) -> Result<()> {
    let tables = user_tables(conn)?;
    if tables.is_empty() {
        let script = format!(
            "BEGIN IMMEDIATE;\n{EVENT_SCHEMA_SQL}\nPRAGMA application_id = {APPLICATION_ID};\nPRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
        );
        conn.execute_batch(&script).map_err(sqlite_err)?;
    }
    validate_database(conn)
}

/// Advance the inline `conversation` projector watermark monotonically in the current transaction.
pub fn advance_projection_watermark(
    conn: &Connection,
    event_seq: i64,
    updated_at: Option<&str>,
) -> Result<()> {
    let ts = updated_at
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    conn.execute(
        "INSERT INTO projection_watermarks VALUES ('conversation', 1, ?1, ?2) \
         ON CONFLICT(projector_name) DO UPDATE SET \
         projector_version = excluded.projector_version, \
         last_event_seq = MAX(last_event_seq, excluded.last_event_seq), \
         updated_at = CASE WHEN excluded.last_event_seq >= last_event_seq \
         THEN excluded.updated_at ELSE updated_at END",
        params![event_seq, ts],
    )
    .map_err(sqlite_err)?;
    Ok(())
}

/// Thread-safe append-only SQLite event store backed by WAL mode.
pub struct ConversationEventStore {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for ConversationEventStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConversationEventStore")
            .field("path", &self.path)
            .finish()
    }
}

impl ConversationEventStore {
    /// Open or initialize an event store database at `path`.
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
        initialize_database(&conn)?;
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

    /// Append one event idempotently on `idempotency_key`.
    ///
    /// If an event with the same `idempotency_key` already exists, the existing
    /// persisted `EventRecord` is returned without modifying `event_log`.
    pub fn append(&self, event: NewEvent) -> Result<EventRecord> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        let tx = conn.transaction().map_err(sqlite_err)?;
        let rec = insert_event_in_tx(&tx, &event)?;
        tx.commit().map_err(sqlite_err)?;
        Ok(rec)
    }

    /// Append a batch of events atomically inside a single SQLite transaction.
    pub fn append_batch(&self, events: &[NewEvent]) -> Result<Vec<EventRecord>> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        let tx = conn.transaction().map_err(sqlite_err)?;
        let mut records = Vec::with_capacity(events.len());
        for ev in events {
            records.push(insert_event_in_tx(&tx, ev)?);
        }
        tx.commit().map_err(sqlite_err)?;
        Ok(records)
    }

    /// Query events ordered by `seq ASC`, with optional `after_seq`, `turn_id`, `event_type`, and `limit`.
    pub fn query_events(
        &self,
        after_seq: i64,
        turn_id: Option<&str>,
        event_type: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<EventRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        let mut sql = String::from(
            "SELECT seq, event_id, event_type, payload_version, turn_id, message_id, \
                    block_id, payload_json, payload_hash, idempotency_key, recorded_at \
             FROM event_log WHERE seq > ?1",
        );
        if turn_id.is_some() {
            sql.push_str(" AND turn_id = ?2");
        } else {
            sql.push_str(" AND (?2 IS NULL OR 1 = 1)");
        }
        if event_type.is_some() {
            sql.push_str(" AND event_type = ?3");
        } else {
            sql.push_str(" AND (?3 IS NULL OR 1 = 1)");
        }
        sql.push_str(" ORDER BY seq ASC");
        if let Some(lim) = limit {
            sql.push_str(&format!(" LIMIT {lim}"));
        }
        let mut stmt = conn.prepare(&sql).map_err(sqlite_err)?;
        let rows = stmt
            .query_map(params![after_seq, turn_id, event_type], row_to_event_record)
            .map_err(sqlite_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(sqlite_err)?);
        }
        Ok(out)
    }

    /// Store a content-addressed object idempotently by SHA-256 hash of `payload`.
    pub fn put_object(&self, codec: &str, payload: &[u8]) -> Result<ContentObject> {
        let content_hash = sha256_hex(payload);
        let byte_length = payload.len();
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO content_objects (content_hash, codec, payload, byte_length) \
             VALUES (?1, ?2, ?3, ?4)",
            params![content_hash, codec, payload, byte_length as i64],
        )
        .map_err(sqlite_err)?;
        Ok(ContentObject {
            content_hash,
            codec: codec.to_string(),
            payload: payload.to_vec(),
            byte_length,
        })
    }

    /// Retrieve a content-addressed object by its SHA-256 `content_hash`.
    pub fn read_object(&self, content_hash: &str) -> Result<Option<ContentObject>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        conn.query_row(
            "SELECT content_hash, codec, payload, byte_length FROM content_objects WHERE content_hash = ?1",
            params![content_hash],
            |row| {
                let len: i64 = row.get(3)?;
                Ok(ContentObject {
                    content_hash: row.get(0)?,
                    codec: row.get(1)?,
                    payload: row.get(2)?,
                    byte_length: usize::try_from(len.max(0)).unwrap_or(0),
                })
            },
        )
        .optional()
        .map_err(sqlite_err)
    }

    /// Advance the `conversation` projector watermark to at least `event_seq`.
    pub fn advance_watermark(&self, event_seq: i64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        advance_projection_watermark(&conn, event_seq, None)
    }

    /// Read the current `last_event_seq` watermark for `projector_name` (e.g. `"conversation"`).
    pub fn watermark(&self, projector_name: &str) -> Result<Option<i64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("event store mutex poisoned".to_string()))?;
        conn.query_row(
            "SELECT last_event_seq FROM projection_watermarks WHERE projector_name = ?1",
            params![projector_name],
            |row| row.get(0),
        )
        .optional()
        .map_err(sqlite_err)
    }
}

fn insert_event_in_tx(conn: &Connection, event: &NewEvent) -> Result<EventRecord> {
    if event.payload_version <= 0 {
        return Err(QwenPawError::Validation(
            "payload_version must be > 0".to_string(),
        ));
    }
    if event.idempotency_key.trim().is_empty() {
        return Err(QwenPawError::Validation(
            "idempotency_key must not be empty".to_string(),
        ));
    }
    if let Some(existing) = conn
        .query_row(
            "SELECT seq, event_id, event_type, payload_version, turn_id, message_id, \
                    block_id, payload_json, payload_hash, idempotency_key, recorded_at \
             FROM event_log WHERE idempotency_key = ?1",
            params![event.idempotency_key],
            row_to_event_record,
        )
        .optional()
        .map_err(sqlite_err)?
    {
        return Ok(existing);
    }

    let event_id = event
        .event_id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let payload_json = serde_json::to_string(&event.payload)?;
    let payload_hash = sha256_hex(payload_json.as_bytes());
    let recorded_at = event
        .recorded_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339());

    conn.execute(
        "INSERT INTO event_log \
         (event_id, event_type, payload_version, turn_id, message_id, block_id, \
          payload_json, payload_hash, idempotency_key, recorded_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            event_id,
            event.event_type,
            event.payload_version,
            event.turn_id,
            event.message_id,
            event.block_id,
            payload_json,
            payload_hash,
            event.idempotency_key,
            recorded_at
        ],
    )
    .map_err(sqlite_err)?;

    let seq = conn.last_insert_rowid();
    Ok(EventRecord {
        seq,
        event_id,
        event_type: event.event_type.clone(),
        payload_version: event.payload_version,
        turn_id: event.turn_id.clone(),
        message_id: event.message_id.clone(),
        block_id: event.block_id.clone(),
        payload: event.payload.clone(),
        payload_hash,
        idempotency_key: event.idempotency_key.clone(),
        recorded_at,
    })
}

fn row_to_event_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    let payload_json: String = row.get(7)?;
    let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
    Ok(EventRecord {
        seq: row.get(0)?,
        event_id: row.get(1)?,
        event_type: row.get(2)?,
        payload_version: row.get(3)?,
        turn_id: row.get(4)?,
        message_id: row.get(5)?,
        block_id: row.get(6)?,
        payload,
        payload_hash: row.get(8)?,
        idempotency_key: row.get(9)?,
        recorded_at: row.get(10)?,
    })
}
