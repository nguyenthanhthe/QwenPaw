//! Inbox events, execution traces, desktop notifications, console push messages,
//! and bounded SSE replay ring buffers matching `app/{inbox*,notification_store,console_push_store,replay_store}.py`.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::io::{with_file_lock, write_json_atomic};

const MAX_INBOX_EVENTS: usize = 5000;
const MAX_NOTIFICATIONS: usize = 500;
const NOTIFICATION_MAX_AGE_SECS: f64 = 300.0;
const MAX_PUSH_MESSAGES: usize = 500;
const PUSH_MAX_AGE_SECS: f64 = 60.0;
const DEFAULT_REPLAY_MAX_BYTES: usize = 4 * 1024 * 1024;

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// NotificationStore (`app/notification_store.py`)
// ---------------------------------------------------------------------------

/// Non-consuming desktop notification entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub id: String,
    pub category: String,
    pub agent_id: String,
    pub title: String,
    pub body: String,
    pub created_at: f64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub inbox_event_id: Option<String>,
}

/// Bounded in-memory notification ring buffer (500 items, 300s TTL).
#[derive(Debug, Clone)]
pub struct NotificationStore {
    events: Arc<Mutex<VecDeque<NotificationEvent>>>,
    max_events: usize,
    max_age_secs: f64,
}

impl Default for NotificationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationStore {
    pub fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_NOTIFICATIONS))),
            max_events: MAX_NOTIFICATIONS,
            max_age_secs: NOTIFICATION_MAX_AGE_SECS,
        }
    }

    /// Publish a transient notification without consuming any inbox item.
    pub fn publish(
        &self,
        category: impl Into<String>,
        agent_id: impl Into<String>,
        title: impl Into<String>,
        body: &str,
        event_id: Option<String>,
        session_id: Option<String>,
    ) -> NotificationEvent {
        let id = event_id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let truncated_body: String = body.chars().take(500).collect();
        let entry = NotificationEvent {
            id,
            category: category.into(),
            agent_id: agent_id.into(),
            title: title.into(),
            body: truncated_body,
            created_at: unix_now_secs(),
            session_id,
            inbox_event_id: event_id,
        };
        if let Ok(mut guard) = self.events.lock() {
            while guard.len() >= self.max_events {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        entry
    }

    /// Forward supported inbox sources (`cron`, `heartbeat`, `mail`), suppressing
    /// empty / `HEARTBEAT_OK` successful heartbeat results.
    pub fn publish_inbox(&self, event: &InboxEvent) {
        if !matches!(event.source_type.as_str(), "cron" | "heartbeat" | "mail") {
            return;
        }
        let body = event.body.trim();
        if event.source_type == "heartbeat"
            && event.status == "success"
            && matches!(
                body,
                "" | "HEARTBEAT_OK" | "Heartbeat task finished successfully."
            )
        {
            return;
        }
        self.publish(
            event.source_type.clone(),
            event.agent_id.clone(),
            event.title.clone(),
            body,
            Some(event.id.clone()),
            None,
        );
    }

    /// Return all non-expired notifications without consuming them.
    pub fn snapshot(&self) -> Vec<NotificationEvent> {
        let cutoff = unix_now_secs() - self.max_age_secs;
        let Ok(mut guard) = self.events.lock() else {
            return Vec::new();
        };
        while guard.front().is_some_and(|e| e.created_at < cutoff) {
            guard.pop_front();
        }
        guard.iter().cloned().collect()
    }
}

// ---------------------------------------------------------------------------
// InboxStore (`app/inbox_store.py`)
// ---------------------------------------------------------------------------

/// Persisted inbox event item (`inbox_events.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxEvent {
    pub id: String,
    pub agent_id: String,
    pub source_type: String,
    pub source_id: String,
    pub event_type: String,
    pub status: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub payload: BTreeMap<String, Value>,
    #[serde(default)]
    pub read: bool,
    pub created_at: f64,
}

/// Filter parameters for querying [`InboxStore`].
#[derive(Debug, Clone, Default)]
pub struct InboxQuery {
    pub limit: usize,
    pub offset: usize,
    pub source_types: Option<HashSet<String>>,
    pub status: Option<String>,
    pub agent_id: Option<String>,
    pub unread_only: bool,
}

/// JSON-backed inbox event store (`inbox_events.json`, capped at 5,000 events).
#[derive(Debug, Clone)]
pub struct InboxStore {
    path: PathBuf,
    notifications: Option<NotificationStore>,
    lock: Arc<Mutex<()>>,
}

impl InboxStore {
    pub fn new(path: impl Into<PathBuf>, notifications: Option<NotificationStore>) -> Self {
        Self {
            path: path.into(),
            notifications,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_events_unlocked(&self) -> Vec<InboxEvent> {
        if !self.path.exists() {
            return Vec::new();
        }
        match fs::read_to_string(&self.path) {
            Ok(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn save_events_unlocked(&self, events: &[InboxEvent]) -> Result<()> {
        write_json_atomic(&self.path, events)
    }

    /// Append a new inbox event at the head (newest first) and publish to notifications if attached.
    #[allow(clippy::too_many_arguments)]
    pub fn append_event(
        &self,
        agent_id: Option<&str>,
        source_type: impl Into<String>,
        source_id: Option<&str>,
        event_type: impl Into<String>,
        status: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
        severity: Option<&str>,
        payload: Option<BTreeMap<String, Value>>,
    ) -> Result<InboxEvent> {
        let event = InboxEvent {
            id: Uuid::new_v4().to_string(),
            agent_id: agent_id.unwrap_or("default").to_string(),
            source_type: source_type.into(),
            source_id: source_id.unwrap_or("").to_string(),
            event_type: event_type.into(),
            status: status.into(),
            severity: severity.unwrap_or("info").to_string(),
            title: title.into(),
            body: body.into(),
            payload: payload.unwrap_or_default(),
            read: false,
            created_at: unix_now_secs(),
        };
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("inbox mutex poisoned".to_string()))?;
        with_file_lock(&self.path, || {
            let mut events = self.load_events_unlocked();
            events.insert(0, event.clone());
            events.truncate(MAX_INBOX_EVENTS);
            self.save_events_unlocked(&events)
        })?;
        if let Some(notif) = &self.notifications {
            notif.publish_inbox(&event);
        }
        Ok(event)
    }

    /// Filter and paginate inbox events.
    pub fn query_events(&self, query: &InboxQuery) -> Result<Vec<InboxEvent>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("inbox mutex poisoned".to_string()))?;
        let events = with_file_lock(&self.path, || Ok(self.load_events_unlocked()))?;
        let limit = if query.limit == 0 { 50 } else { query.limit };
        let filtered = events
            .into_iter()
            .filter(|e| {
                query
                    .source_types
                    .as_ref()
                    .is_none_or(|st| st.contains(&e.source_type))
            })
            .filter(|e| query.status.as_deref().is_none_or(|s| e.status == s))
            .filter(|e| query.agent_id.as_deref().is_none_or(|a| e.agent_id == a))
            .filter(|e| !query.unread_only || !e.read)
            .skip(query.offset)
            .take(limit)
            .collect();
        Ok(filtered)
    }

    /// Convenience wrapper over [`Self::query_events`] for a single optional `source_type`.
    pub fn list_events(
        &self,
        limit: usize,
        offset: usize,
        source_type: Option<&str>,
        status: Option<&str>,
        agent_id: Option<&str>,
        unread_only: bool,
    ) -> Result<Vec<InboxEvent>> {
        let source_types = source_type.map(|s| {
            let mut set = HashSet::new();
            set.insert(s.to_string());
            set
        });
        self.query_events(&InboxQuery {
            limit,
            offset,
            source_types,
            status: status.map(ToOwned::to_owned),
            agent_id: agent_id.map(ToOwned::to_owned),
            unread_only,
        })
    }

    /// Mark specific event IDs as read. Returns count of newly marked events.
    pub fn mark_read(&self, event_ids: &[String]) -> Result<usize> {
        let target: HashSet<&str> = event_ids.iter().map(String::as_str).collect();
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("inbox mutex poisoned".to_string()))?;
        with_file_lock(&self.path, || {
            let mut events = self.load_events_unlocked();
            let mut updated = 0usize;
            for ev in &mut events {
                if target.contains(ev.id.as_str()) && !ev.read {
                    ev.read = true;
                    updated += 1;
                }
            }
            if updated > 0 {
                self.save_events_unlocked(&events)?;
            }
            Ok(updated)
        })
    }

    /// Mark all inbox events (optionally scoped to `agent_id`) as read.
    pub fn mark_all_read(&self, agent_id: Option<&str>) -> Result<usize> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("inbox mutex poisoned".to_string()))?;
        with_file_lock(&self.path, || {
            let mut events = self.load_events_unlocked();
            let mut updated = 0usize;
            for ev in &mut events {
                if agent_id.is_none_or(|a| ev.agent_id == a) && !ev.read {
                    ev.read = true;
                    updated += 1;
                }
            }
            if updated > 0 {
                self.save_events_unlocked(&events)?;
            }
            Ok(updated)
        })
    }

    /// Delete one inbox event by ID. Returns `true` if deleted.
    pub fn delete_event(&self, event_id: &str) -> Result<bool> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("inbox mutex poisoned".to_string()))?;
        with_file_lock(&self.path, || {
            let mut events = self.load_events_unlocked();
            let before = events.len();
            events.retain(|e| e.id != event_id);
            if events.len() == before {
                return Ok(false);
            }
            self.save_events_unlocked(&events)?;
            Ok(true)
        })
    }
}

// ---------------------------------------------------------------------------
// InboxTraceStore (`app/inbox_trace_store.py`)
// ---------------------------------------------------------------------------

/// Persisted background-run execution trace (`inbox_traces/<run_id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxTrace {
    pub run_id: String,
    pub created_at: f64,
    #[serde(default)]
    pub completed_at: Option<f64>,
    pub status: String,
    #[serde(default)]
    pub meta: BTreeMap<String, Value>,
    #[serde(default)]
    pub events: Vec<BTreeMap<String, Value>>,
}

/// Directory-backed trace store for cron/heartbeat/mail runs.
#[derive(Debug, Clone)]
pub struct InboxTraceStore {
    trace_dir: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl InboxTraceStore {
    pub fn new(trace_dir: impl Into<PathBuf>) -> Self {
        Self {
            trace_dir: trace_dir.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn trace_path(&self, run_id: &str) -> Result<PathBuf> {
        if run_id.is_empty()
            || run_id.contains('/')
            || run_id.contains('\\')
            || run_id.contains("..")
        {
            return Err(QwenPawError::Validation(format!(
                "invalid trace run_id: '{run_id}'"
            )));
        }
        Ok(self.trace_dir.join(format!("{run_id}.json")))
    }

    pub fn create_trace(
        &self,
        run_id: &str,
        meta: Option<BTreeMap<String, Value>>,
    ) -> Result<InboxTrace> {
        let path = self.trace_path(run_id)?;
        let trace = InboxTrace {
            run_id: run_id.to_string(),
            created_at: unix_now_secs(),
            completed_at: None,
            status: "running".to_string(),
            meta: meta.unwrap_or_default(),
            events: Vec::new(),
        };
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("trace mutex poisoned".to_string()))?;
        with_file_lock(&path, || write_json_atomic(&path, &trace))?;
        Ok(trace)
    }

    pub fn append_trace_events(
        &self,
        run_id: &str,
        new_events: &[BTreeMap<String, Value>],
    ) -> Result<InboxTrace> {
        let path = self.trace_path(run_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("trace mutex poisoned".to_string()))?;
        with_file_lock(&path, || {
            let mut trace = self.read_or_new_unlocked(&path, run_id)?;
            trace.events.extend(new_events.iter().cloned());
            write_json_atomic(&path, &trace)?;
            Ok(trace)
        })
    }

    pub fn finalize_trace(&self, run_id: &str, status: &str) -> Result<InboxTrace> {
        let path = self.trace_path(run_id)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("trace mutex poisoned".to_string()))?;
        with_file_lock(&path, || {
            let mut trace = self.read_or_new_unlocked(&path, run_id)?;
            trace.status = status.to_string();
            trace.completed_at = Some(unix_now_secs());
            write_json_atomic(&path, &trace)?;
            Ok(trace)
        })
    }

    pub fn get_trace(&self, run_id: &str) -> Result<Option<InboxTrace>> {
        let path = self.trace_path(run_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| QwenPawError::Storage("trace mutex poisoned".to_string()))?;
        let raw = fs::read_to_string(&path)?;
        let trace: InboxTrace = serde_json::from_str(&raw)?;
        Ok(Some(trace))
    }

    pub fn delete_trace(&self, run_id: &str) -> Result<bool> {
        let path = self.trace_path(run_id)?;
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(path)?;
        Ok(true)
    }

    fn read_or_new_unlocked(&self, path: &Path, run_id: &str) -> Result<InboxTrace> {
        if !path.exists() {
            return Ok(InboxTrace {
                run_id: run_id.to_string(),
                created_at: unix_now_secs(),
                completed_at: None,
                status: "running".to_string(),
                meta: BTreeMap::new(),
                events: Vec::new(),
            });
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(QwenPawError::from)
    }
}

// ---------------------------------------------------------------------------
// ConsolePushStore (`app/console_push_store.py`)
// ---------------------------------------------------------------------------

/// External DTO returned to frontend push-message polling clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolePushMessage {
    pub id: String,
    pub text: String,
    pub sticky: bool,
}

#[derive(Debug, Clone)]
struct StoredPushMessage {
    id: String,
    text: String,
    sticky: bool,
    ts: f64,
    session_id: String,
}

/// Bounded in-memory push message queue (500 items, 60s TTL).
#[derive(Debug, Clone)]
pub struct ConsolePushStore {
    messages: Arc<Mutex<Vec<StoredPushMessage>>>,
    max_messages: usize,
    max_age_secs: f64,
}

impl Default for ConsolePushStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsolePushStore {
    pub fn new() -> Self {
        Self {
            messages: Arc::new(Mutex::new(Vec::new())),
            max_messages: MAX_PUSH_MESSAGES,
            max_age_secs: PUSH_MAX_AGE_SECS,
        }
    }

    pub fn append(&self, session_id: &str, text: &str, sticky: bool) {
        if session_id.is_empty() || text.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.messages.lock() {
            guard.push(StoredPushMessage {
                id: Uuid::new_v4().to_string(),
                text: text.to_string(),
                sticky,
                ts: unix_now_secs(),
                session_id: session_id.to_string(),
            });
            if guard.len() > self.max_messages {
                guard.sort_by(|a, b| a.ts.total_cmp(&b.ts));
                let excess = guard.len() - self.max_messages;
                guard.drain(..excess);
            }
        }
    }

    pub fn take(&self, session_id: &str) -> Vec<ConsolePushMessage> {
        if session_id.is_empty() {
            return Vec::new();
        }
        let Ok(mut guard) = self.messages.lock() else {
            return Vec::new();
        };
        Self::prune_locked(&mut guard, self.max_age_secs);
        let mut taken = Vec::new();
        let mut remaining = Vec::with_capacity(guard.len());
        for item in guard.drain(..) {
            if item.session_id == session_id {
                taken.push(ConsolePushMessage {
                    id: item.id,
                    text: item.text,
                    sticky: item.sticky,
                });
            } else {
                remaining.push(item);
            }
        }
        *guard = remaining;
        taken
    }

    pub fn take_all(&self) -> Vec<ConsolePushMessage> {
        let Ok(mut guard) = self.messages.lock() else {
            return Vec::new();
        };
        Self::prune_locked(&mut guard, self.max_age_secs);
        guard
            .drain(..)
            .map(|item| ConsolePushMessage {
                id: item.id,
                text: item.text,
                sticky: item.sticky,
            })
            .collect()
    }

    pub fn get_recent(&self, max_age_seconds: Option<f64>) -> Result<Vec<ConsolePushMessage>> {
        let max_age = max_age_seconds.unwrap_or(self.max_age_secs);
        if max_age < 0.0 {
            return Err(QwenPawError::Validation(
                "max_age_seconds must be non-negative".to_string(),
            ));
        }
        let Ok(mut guard) = self.messages.lock() else {
            return Ok(Vec::new());
        };
        Self::prune_locked(&mut guard, max_age);
        Ok(guard
            .iter()
            .map(|item| ConsolePushMessage {
                id: item.id.clone(),
                text: item.text.clone(),
                sticky: item.sticky,
            })
            .collect())
    }

    fn prune_locked(items: &mut Vec<StoredPushMessage>, max_age_secs: f64) {
        let cutoff = unix_now_secs() - max_age_secs;
        items.retain(|m| m.ts >= cutoff);
    }
}

// ---------------------------------------------------------------------------
// ReplayStore (`app/replay_store.py`)
// ---------------------------------------------------------------------------

/// One buffered SSE replay frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEntry {
    pub seq: u64,
    pub sse: String,
    pub receipt: Option<String>,
}

/// Bounded in-memory SSE stream replay buffer for client reconnects.
#[derive(Debug, Clone)]
pub struct ReplayStore {
    inner: Arc<Mutex<ReplayStoreInner>>,
}

#[derive(Debug)]
struct ReplayStoreInner {
    max_bytes: usize,
    current_bytes: usize,
    next_seq: u64,
    evicted: bool,
    materialized: bool,
    entries: VecDeque<ReplayEntry>,
}

impl Default for ReplayStore {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_MAX_BYTES)
    }
}

impl ReplayStore {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ReplayStoreInner {
                max_bytes: max_bytes.max(1024),
                current_bytes: 0,
                next_seq: 1,
                evicted: false,
                materialized: false,
                entries: VecDeque::new(),
            })),
        }
    }

    /// Append one serialized SSE chunk; evicts oldest frames if `max_bytes` is exceeded.
    pub fn append(&self, sse: impl Into<String>, receipt: Option<String>) -> u64 {
        let sse = sse.into();
        let entry_len = sse.len() + receipt.as_ref().map_or(0, String::len);
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        let seq = guard.next_seq;
        guard.next_seq += 1;
        guard.current_bytes += entry_len;
        guard.entries.push_back(ReplayEntry { seq, sse, receipt });
        while guard.current_bytes > guard.max_bytes && guard.entries.len() > 1 {
            if let Some(removed) = guard.entries.pop_front() {
                let removed_len =
                    removed.sse.len() + removed.receipt.as_ref().map_or(0, String::len);
                guard.current_bytes = guard.current_bytes.saturating_sub(removed_len);
                guard.evicted = true;
            }
        }
        seq
    }

    /// Replay buffered frames with `seq > after_seq`.
    pub fn replay(&self, after_seq: u64) -> Vec<ReplayEntry> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .cloned()
            .collect()
    }

    /// Capture all buffered SSE payloads in chronological order.
    pub fn capture(&self) -> Vec<String> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard.entries.iter().map(|e| e.sse.clone()).collect()
    }

    pub fn has_evicted(&self) -> bool {
        self.inner.lock().is_ok_and(|g| g.evicted)
    }

    pub fn mark_materialized(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.materialized = true;
        }
    }

    pub fn is_materialized(&self) -> bool {
        self.inner.lock().is_ok_and(|g| g.materialized)
    }

    pub fn requires_resync(&self, after_seq: u64) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return true;
        };
        if !guard.evicted {
            return false;
        }
        match guard.entries.front() {
            Some(first) => after_seq + 1 < first.seq,
            None => true,
        }
    }

    pub fn approx_bytes(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.current_bytes)
    }
}
