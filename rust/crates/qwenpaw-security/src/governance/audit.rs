//! SQLite-backed append-only governance audit log (`AuditLogger` / `AuditLog`).
//!
//! Matches `src/qwenpaw/governance/audit.py` schema byte-for-byte:
//! `audit_events(ts INTEGER, workspace_dir, agent_id, session_id, tool_name, target, decision, reason, extra)`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use qwenpaw_types::constants::resolve_working_dir;
use qwenpaw_types::{QwenPawError, Result};
use rusqlite::{params, types::Value as SqlValue, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::governance::policy::{GovernanceDecision, ToolCallSpec};

const AUDIT_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS audit_events (
    ts            INTEGER NOT NULL,
    workspace_dir TEXT NOT NULL,
    agent_id      TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    target        TEXT NOT NULL,
    decision      TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    extra         TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
CREATE INDEX IF NOT EXISTS idx_audit_workspace ON audit_events(workspace_dir);
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_events(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events(tool_name);
";

/// Maximum records retained before auto-purge fires.
pub const AUDIT_MAX_RECORDS: usize = 100_000;
/// Number of oldest records evicted during each auto-purge.
pub const AUDIT_PURGE_COUNT: usize = 10_000;
const AUDIT_CHECK_INTERVAL: usize = 1_000;

/// A single governance audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Milliseconds since Unix epoch (UTC).
    pub ts: i64,
    pub workspace_dir: String,
    pub agent_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub target: String,
    pub decision: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

/// Filter and pagination criteria for [`AuditLogger::query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQuery {
    pub workspace_dir: Option<String>,
    pub agent_id: Option<String>,
    pub tool_name: Option<String>,
    pub decision: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: usize,
    pub offset: usize,
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self {
            workspace_dir: None,
            agent_id: None,
            tool_name: None,
            decision: None,
            since: None,
            until: None,
            limit: 100,
            offset: 0,
        }
    }
}

struct AuditState {
    conn: Option<Connection>,
    insert_count: usize,
}

/// Thread-safe, SQLite-backed append-only governance audit logger.
pub struct AuditLogger {
    db_path: PathBuf,
    state: Mutex<AuditState>,
}

/// Upstream-compatible alias for [`AuditLogger`].
pub type AuditLog = AuditLogger;

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl AuditLogger {
    /// Open or create `audit.db` inside `db_dir` (defaults to `WORKING_DIR/governance`).
    pub fn open(db_dir: Option<&Path>) -> Result<Self> {
        let dir = match db_dir {
            Some(d) => d.to_path_buf(),
            None => resolve_working_dir().join("governance"),
        };
        Self::open_path(dir.join("audit.db"))
    }

    /// Open or create an audit SQLite database at an explicit file path.
    pub fn open_path(db_path: impl Into<PathBuf>) -> Result<Self> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&db_path)
            .map_err(|e| QwenPawError::Storage(format!("Failed to open audit.db: {e}")))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        migrate_legacy_schema(&conn)?;
        conn.execute_batch(AUDIT_SCHEMA).map_err(|e| {
            QwenPawError::Storage(format!("Failed to initialize audit schema: {e}"))
        })?;

        Ok(Self {
            db_path,
            state: Mutex::new(AuditState {
                conn: Some(conn),
                insert_count: 0,
            }),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Immediately record a governance decision to SQLite.
    ///
    /// Swallows SQLite errors (matching `audit.py`) so an audit write failure
    /// never disrupts policy evaluation.
    pub fn record(
        &self,
        workspace_dir: &str,
        tc_spec: &ToolCallSpec,
        decision: &GovernanceDecision,
    ) {
        let now_ms = Utc::now().timestamp_millis();
        self.record_at(now_ms, workspace_dir, tc_spec, decision, "{}");
    }

    /// Record an audit event with an explicit UTC millisecond timestamp and extra JSON.
    pub fn record_at(
        &self,
        ts_ms: i64,
        workspace_dir: &str,
        tc_spec: &ToolCallSpec,
        decision: &GovernanceDecision,
        extra_json: &str,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        let Some(ref conn) = state.conn else {
            return;
        };
        let res = conn.execute(
            "INSERT INTO audit_events \
             (ts, workspace_dir, agent_id, session_id, tool_name, target, decision, reason, extra) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                ts_ms,
                workspace_dir,
                tc_spec.agent_id,
                tc_spec.session_id,
                tc_spec.tool_name,
                tc_spec.target,
                decision.action.as_str(),
                decision.reason,
                extra_json,
            ],
        );
        if res.is_ok() {
            state.insert_count += 1;
            if state.insert_count >= AUDIT_CHECK_INTERVAL {
                state.insert_count = 0;
                if let Ok(total) = count_rows(conn) {
                    if total >= AUDIT_MAX_RECORDS {
                        let _ = auto_purge_locked(conn);
                    }
                }
            }
        }
    }

    /// Query audit events with filtering and pagination. Returns `(events, total)`.
    pub fn query(&self, filter: &AuditQuery) -> (Vec<AuditEvent>, usize) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref conn) = guard.conn else {
            return (Vec::new(), 0);
        };

        let mut clauses: Vec<&'static str> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();

        if let Some(ref ws) = filter.workspace_dir {
            if !ws.is_empty() {
                clauses.push("workspace_dir = ?");
                values.push(SqlValue::Text(ws.clone()));
            }
        }
        if let Some(ref agent) = filter.agent_id {
            if !agent.is_empty() {
                clauses.push("agent_id = ?");
                values.push(SqlValue::Text(agent.clone()));
            }
        }
        if let Some(ref tool) = filter.tool_name {
            if !tool.is_empty() {
                clauses.push("tool_name = ?");
                values.push(SqlValue::Text(tool.clone()));
            }
        }
        if let Some(ref dec) = filter.decision {
            if !dec.is_empty() {
                clauses.push("decision = ?");
                values.push(SqlValue::Text(dec.clone()));
            }
        }
        if let Some(since) = filter.since {
            clauses.push("ts >= ?");
            values.push(SqlValue::Integer(since));
        }
        if let Some(until) = filter.until {
            clauses.push("ts <= ?");
            values.push(SqlValue::Integer(until));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM audit_events{where_sql}");
        let total: usize = conn
            .query_row(
                &count_sql,
                rusqlite::params_from_iter(values.iter()),
                |row| row.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as usize)
            .unwrap_or(0);

        let data_sql = format!(
            "SELECT ts, workspace_dir, agent_id, session_id, tool_name, target, decision, reason, extra \
             FROM audit_events{where_sql} ORDER BY ts DESC LIMIT ? OFFSET ?"
        );
        let mut data_values = values;
        data_values.push(SqlValue::Integer(filter.limit as i64));
        data_values.push(SqlValue::Integer(filter.offset as i64));

        let Ok(mut stmt) = conn.prepare(&data_sql) else {
            return (Vec::new(), 0);
        };
        let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(data_values.iter()), |row| {
            let extra_str: String = row.get(8)?;
            let extra = serde_json::from_str(&extra_str).unwrap_or_default();
            Ok(AuditEvent {
                ts: row.get(0)?,
                workspace_dir: row.get(1)?,
                agent_id: row.get(2)?,
                session_id: row.get(3)?,
                tool_name: row.get(4)?,
                target: row.get(5)?,
                decision: row.get(6)?,
                reason: row.get(7)?,
                extra,
            })
        }) else {
            return (Vec::new(), 0);
        };

        let events: Vec<AuditEvent> = rows.flatten().collect();
        (events, total)
    }

    /// Delete records strictly older than `before_ms` (Unix ms UTC) and `VACUUM`.
    pub fn purge(&self, before_ms: i64) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref conn) = guard.conn else {
            return 0;
        };
        let deleted = conn
            .execute("DELETE FROM audit_events WHERE ts < ?1", params![before_ms])
            .unwrap_or(0);
        if deleted > 0 {
            let _ = conn.execute("VACUUM", []);
        }
        deleted
    }

    /// Return the total number of persisted audit rows.
    pub fn count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref conn) = guard.conn else {
            return 0;
        };
        count_rows(conn).unwrap_or(0)
    }

    /// `VACUUM` and close the underlying SQLite connection.
    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = guard.conn.take() {
            let _ = conn.execute("VACUUM", []);
            let _ = conn.close();
        }
    }
}

fn migrate_legacy_schema(conn: &Connection) -> Result<()> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(audit_events)")
        .map_err(|e| QwenPawError::Storage(format!("PRAGMA table_info failed: {e}")))?;
    let mut legacy_text_ts = false;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?))
        })
        .map_err(|e| QwenPawError::Storage(format!("table_info query failed: {e}")))?;
    for pair in rows.flatten() {
        if pair.0 == "ts" && !pair.1.eq_ignore_ascii_case("INTEGER") {
            legacy_text_ts = true;
            break;
        }
    }
    drop(stmt);
    if legacy_text_ts {
        conn.execute("DROP TABLE audit_events", []).map_err(|e| {
            QwenPawError::Storage(format!("Failed to drop legacy audit table: {e}"))
        })?;
    }
    Ok(())
}

fn count_rows(conn: &Connection) -> rusqlite::Result<usize> {
    conn.query_row("SELECT COUNT(*) FROM audit_events", [], |row| {
        row.get::<_, i64>(0)
    })
    .map(|n| n.max(0) as usize)
}

fn auto_purge_locked(conn: &Connection) -> rusqlite::Result<()> {
    let cutoff: Option<i64> = conn
        .query_row(
            "SELECT rowid FROM audit_events ORDER BY rowid ASC LIMIT 1 OFFSET ?1",
            params![(AUDIT_PURGE_COUNT - 1) as i64],
            |row| row.get(0),
        )
        .ok();
    if let Some(rowid) = cutoff {
        conn.execute("DELETE FROM audit_events WHERE rowid <= ?1", params![rowid])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::policy::GovernanceAction;

    #[test]
    fn audit_logger_records_queries_paginates_and_purges() {
        let tmp = tempfile::tempdir().unwrap();
        let logger = AuditLogger::open(Some(tmp.path())).unwrap();
        assert_eq!(logger.count(), 0);

        let tc1 = ToolCallSpec::new("Read", "/ws/a.rs", "agent-1", "sess-1");
        let tc2 = ToolCallSpec::new("Bash", "rm -rf /", "agent-2", "sess-2");
        logger.record_at(
            1_000,
            "/ws",
            &tc1,
            &GovernanceDecision::new(GovernanceAction::Allow, "workspace"),
            "{}",
        );
        logger.record_at(
            2_000,
            "/ws",
            &tc2,
            &GovernanceDecision::new(GovernanceAction::Deny, "catastrophic"),
            "{}",
        );
        assert_eq!(logger.count(), 2);

        let (events, total) = logger.query(&AuditQuery {
            decision: Some("deny".to_string()),
            ..AuditQuery::default()
        });
        assert_eq!(total, 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tool_name, "Bash");
        assert_eq!(events[0].ts, 2_000);

        // Purge older than 1500ms removes only first row
        let deleted = logger.purge(1_500);
        assert_eq!(deleted, 1);
        assert_eq!(logger.count(), 1);
        logger.close();
    }
}
