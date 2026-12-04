//! In-flight tool-call state tracker and SSE broadcast coordinator matching
//! `src/qwenpaw/tool_calls/` and `/api/tool-calls/*`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Lifecycle state of one tracked tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallState {
    Running,
    Offloaded,
    Completed,
    Failed,
    Cancelled,
}

/// One incremental output chunk broadcast over `/api/tool-calls/{session_id}/{tool_call_id}/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallChunk {
    pub seq: u64,
    pub text: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub done: bool,
}

/// Snapshot metadata for one tracked tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub tool_call_id: String,
    pub session_id: String,
    pub tool_name: String,
    pub state: ToolCallState,
    pub output: String,
    #[serde(default)]
    pub offload_path: Option<String>,
    #[serde(default)]
    pub deadline_epoch_ms: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub end_state: Option<String>,
    #[serde(default)]
    pub force_cancelled: bool,
}

struct TrackedEntry {
    record: ToolCallRecord,
    next_seq: u64,
    tx: broadcast::Sender<ToolCallChunk>,
}

/// Concurrent registry tracking active and recent tool calls per session.
#[derive(Clone, Default)]
pub struct ToolCallTracker {
    entries: Arc<Mutex<HashMap<(String, String), TrackedEntry>>>,
}

impl std::fmt::Debug for ToolCallTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolCallTracker").finish()
    }
}

impl ToolCallTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start tracking a new tool call for `(session_id, tool_call_id)`.
    pub fn start(
        &self,
        session_id: impl Into<String>,
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        timeout_secs: Option<f64>,
    ) -> Result<ToolCallRecord> {
        let session_id = session_id.into();
        let tool_call_id = tool_call_id.into();
        let now = Utc::now();
        let deadline_epoch_ms =
            timeout_secs.map(|s| now.timestamp_millis() + (s.max(0.0) * 1000.0) as i64);
        let record = ToolCallRecord {
            tool_call_id: tool_call_id.clone(),
            session_id: session_id.clone(),
            tool_name: tool_name.into(),
            state: ToolCallState::Running,
            output: String::new(),
            offload_path: None,
            deadline_epoch_ms,
            created_at: now,
            updated_at: now,
            end_state: None,
            force_cancelled: false,
        };
        let (tx, _) = broadcast::channel(128);
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        guard.insert(
            (session_id, tool_call_id),
            TrackedEntry {
                record: record.clone(),
                next_seq: 1,
                tx,
            },
        );
        Ok(record)
    }

    /// Append streaming output to an in-flight tool call and notify SSE subscribers.
    pub fn append_output(&self, session_id: &str, tool_call_id: &str, text: &str) -> Result<u64> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        entry.record.output.push_str(text);
        entry.record.updated_at = Utc::now();
        let seq = entry.next_seq;
        entry.next_seq += 1;
        let _ = entry.tx.send(ToolCallChunk {
            seq,
            text: text.to_string(),
            timestamp: entry.record.updated_at,
            done: false,
        });
        Ok(seq)
    }

    /// Mark a tool call as completed (or failed) with its final output text.
    pub fn finish(
        &self,
        session_id: &str,
        tool_call_id: &str,
        failed: bool,
        final_output: Option<&str>,
    ) -> Result<ToolCallRecord> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        if let Some(text) = final_output {
            entry.record.output = text.to_string();
        }
        if entry.record.state != ToolCallState::Cancelled {
            entry.record.state = if failed {
                ToolCallState::Failed
            } else {
                ToolCallState::Completed
            };
        }
        entry.record.end_state = Some(if failed { "error" } else { "ok" }.to_string());
        entry.record.updated_at = Utc::now();
        let seq = entry.next_seq;
        entry.next_seq += 1;
        let _ = entry.tx.send(ToolCallChunk {
            seq,
            text: String::new(),
            timestamp: entry.record.updated_at,
            done: true,
        });
        Ok(entry.record.clone())
    }

    /// Transition a tool call to `Offloaded` and record its offloaded file path.
    pub fn offload(
        &self,
        session_id: &str,
        tool_call_id: &str,
        offload_path: Option<PathBuf>,
    ) -> Result<ToolCallRecord> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        entry.record.state = ToolCallState::Offloaded;
        entry.record.offload_path = offload_path.map(|p| p.to_string_lossy().to_string());
        entry.record.updated_at = Utc::now();
        Ok(entry.record.clone())
    }

    /// Cancel an active tool call and broadcast termination to subscribers.
    pub fn cancel(&self, session_id: &str, tool_call_id: &str) -> Result<ToolCallRecord> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        entry.record.state = ToolCallState::Cancelled;
        entry.record.force_cancelled = true;
        entry.record.end_state = Some("cancelled".to_string());
        entry.record.updated_at = Utc::now();
        let seq = entry.next_seq;
        entry.next_seq += 1;
        let _ = entry.tx.send(ToolCallChunk {
            seq,
            text: String::new(),
            timestamp: entry.record.updated_at,
            done: true,
        });
        Ok(entry.record.clone())
    }

    /// Extend a running tool call's deadline by `extra_seconds`.
    pub fn extend_deadline(
        &self,
        session_id: &str,
        tool_call_id: &str,
        extra_seconds: f64,
    ) -> Result<ToolCallRecord> {
        if extra_seconds <= 0.0 {
            return Err(QwenPawError::Validation(
                "extra_seconds must be positive".to_string(),
            ));
        }
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get_mut(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        let base = entry
            .record
            .deadline_epoch_ms
            .unwrap_or_else(|| Utc::now().timestamp_millis());
        entry.record.deadline_epoch_ms = Some(base + (extra_seconds * 1000.0) as i64);
        entry.record.updated_at = Utc::now();
        Ok(entry.record.clone())
    }

    /// Fetch one tool call record by `(session_id, tool_call_id)`.
    pub fn get(&self, session_id: &str, tool_call_id: &str) -> Result<Option<ToolCallRecord>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        Ok(guard
            .get(&(session_id.to_string(), tool_call_id.to_string()))
            .map(|e| e.record.clone()))
    }

    /// List all tracked tool calls for `session_id` sorted by `created_at` ascending.
    pub fn list(&self, session_id: &str) -> Result<Vec<ToolCallRecord>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let mut out: Vec<ToolCallRecord> = guard
            .iter()
            .filter(|((sid, _), _)| sid == session_id)
            .map(|(_, entry)| entry.record.clone())
            .collect();
        out.sort_by_key(|r| r.created_at);
        Ok(out)
    }

    /// Subscribe to live streaming output chunks for `(session_id, tool_call_id)`.
    pub fn subscribe(
        &self,
        session_id: &str,
        tool_call_id: &str,
    ) -> Result<broadcast::Receiver<ToolCallChunk>> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| QwenPawError::Storage("tool call tracker mutex poisoned".to_string()))?;
        let entry = guard
            .get(&(session_id.to_string(), tool_call_id.to_string()))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("tool call '{tool_call_id}' not found"))
            })?;
        Ok(entry.tx.subscribe())
    }
}
