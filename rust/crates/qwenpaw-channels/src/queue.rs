//! Unified per-session priority queue manager with debounce merging and backpressure.
//!
//! Mirrors `src/qwenpaw/app/channels/unified_queue_manager.py` and the debounce
//! merge logic from `src/qwenpaw/app/channels/base.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use qwenpaw_types::schemas::ContentBlock;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::task::JoinHandle;

/// Three-tuple isolation key: `(channel_id, session_id, priority_level)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QueueKey {
    pub channel_id: String,
    pub session_id: String,
    pub priority_level: i32,
}

impl QueueKey {
    pub fn new(
        channel_id: impl Into<String>,
        session_id: impl Into<String>,
        priority_level: i32,
    ) -> Self {
        Self {
            channel_id: channel_id.into(),
            session_id: session_id.into(),
            priority_level,
        }
    }
}

/// Determinate admission result returned by [`UnifiedQueueManager::admit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueueResult {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    pub retryable: bool,
}

impl EnqueueResult {
    pub fn accepted() -> Self {
        Self {
            accepted: true,
            reason_code: None,
            retryable: false,
        }
    }

    pub fn rejected(reason_code: impl Into<String>, retryable: bool) -> Self {
        Self {
            accepted: false,
            reason_code: Some(reason_code.into()),
            retryable,
        }
    }
}

/// Normalized inbound channel payload queued per session/priority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueuePayload {
    pub channel_id: String,
    pub session_id: String,
    pub sender_id: String,
    #[serde(default)]
    pub content_parts: Vec<ContentBlock>,
    #[serde(default)]
    pub meta: BTreeMap<String, Value>,
}

impl QueuePayload {
    pub fn new(
        channel_id: impl Into<String>,
        session_id: impl Into<String>,
        sender_id: impl Into<String>,
        content_parts: Vec<ContentBlock>,
    ) -> Self {
        Self {
            channel_id: channel_id.into(),
            session_id: session_id.into(),
            sender_id: sender_id.into(),
            content_parts,
            meta: BTreeMap::new(),
        }
    }

    /// Key for debounce merging (same key = same conversation).
    pub fn get_debounce_key(&self) -> String {
        if !self.session_id.is_empty() {
            return format!("{}:{}", self.channel_id, self.session_id);
        }
        format!("{}:{}", self.channel_id, self.sender_id)
    }

    /// Merge multiple rapid payloads from the same conversation into one payload.
    pub fn merge(items: Vec<QueuePayload>) -> Option<QueuePayload> {
        let mut iter = items.into_iter();
        let mut merged = iter.next()?;
        for item in iter {
            merged.content_parts.extend(item.content_parts);
            for key in [
                "conversation_id",
                "message_id",
                "incoming_message",
                "thread_id",
            ] {
                if let Some(v) = item.meta.get(key) {
                    merged.meta.insert(key.to_string(), v.clone());
                }
            }
            for (k, v) in item.meta {
                merged.meta.entry(k).or_insert(v);
            }
        }
        Some(merged)
    }
}

/// Per-queue runtime metrics entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueMetricEntry {
    pub channel_id: String,
    pub session_id: String,
    pub priority_level: i32,
    pub qsize: usize,
    pub unfinished: usize,
    pub processed_count: u64,
    pub age_seconds: f64,
    pub idle_seconds: f64,
}

/// Snapshot returned by [`UnifiedQueueManager::get_metrics`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueMetrics {
    pub total_queues: usize,
    pub queues: Vec<QueueMetricEntry>,
}

/// Consumer callback invoked sequentially for each `(channel_id, session_id, priority_level)` queue.
#[async_trait]
pub trait QueueConsumer: Send + Sync {
    async fn handle(&self, key: &QueueKey, payload: QueuePayload) -> Result<()>;
}

struct QueueState {
    tx: mpsc::Sender<QueuePayload>,
    handle: JoinHandle<()>,
    created_at: Instant,
    last_activity: Arc<Mutex<Instant>>,
    queued_count: Arc<AtomicUsize>,
    unfinished: Arc<AtomicUsize>,
    processed_count: Arc<AtomicU64>,
    drained_notify: Arc<Notify>,
    alive: Arc<AtomicBool>,
}

/// Unified queue manager with per-session priority isolation, debounce merging,
/// bounded backpressure, graceful draining, and idle reaping.
pub struct UnifiedQueueManager {
    consumer: Arc<dyn QueueConsumer>,
    queue_maxsize: usize,
    debounce_window: Duration,
    idle_timeout: Duration,
    queues: Arc<Mutex<HashMap<QueueKey, QueueState>>>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for UnifiedQueueManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnifiedQueueManager")
            .field("queue_maxsize", &self.queue_maxsize)
            .field("debounce_window", &self.debounce_window)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl UnifiedQueueManager {
    pub fn new(consumer: Arc<dyn QueueConsumer>) -> Self {
        Self {
            consumer,
            queue_maxsize: 1000,
            debounce_window: Duration::ZERO,
            idle_timeout: Duration::from_secs(600),
            queues: Arc::new(Mutex::new(HashMap::new())),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_maxsize(mut self, maxsize: usize) -> Self {
        self.queue_maxsize = maxsize.max(1);
        self
    }

    pub fn with_debounce_window(mut self, window: Duration) -> Self {
        self.debounce_window = window;
        self
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Enqueue a payload using the default 30-second admission timeout.
    pub async fn enqueue(
        &self,
        channel_id: &str,
        session_id: &str,
        priority_level: i32,
        payload: QueuePayload,
    ) -> Result<()> {
        let res = self
            .admit(
                channel_id,
                session_id,
                priority_level,
                payload,
                Duration::from_secs(30),
                None,
            )
            .await;
        if res.accepted {
            Ok(())
        } else {
            Err(QwenPawError::Channel(
                res.reason_code
                    .unwrap_or_else(|| "QUEUE_REJECTED".to_string()),
            ))
        }
    }

    /// Admit a payload with bounded backpressure, timeout, and optional ownership guard.
    pub async fn admit(
        &self,
        channel_id: &str,
        session_id: &str,
        priority_level: i32,
        payload: QueuePayload,
        timeout: Duration,
        admission_guard: Option<&(dyn Fn() -> Option<EnqueueResult> + Send + Sync)>,
    ) -> EnqueueResult {
        if self.closed.load(Ordering::SeqCst) {
            return EnqueueResult::rejected("QUEUE_CLOSED", true);
        }
        if let Some(guard) = admission_guard {
            if let Some(rej) = guard() {
                return rej;
            }
        }

        let key = QueueKey::new(channel_id, session_id, priority_level);
        let (tx, queued_count, unfinished, last_activity, alive) =
            match self.get_or_create_queue(key).await {
                Some(tuple) => tuple,
                None => return EnqueueResult::rejected("QUEUE_CLOSED", true),
            };

        let reserve_res = tokio::time::timeout(timeout, tx.reserve()).await;
        match reserve_res {
            Err(_) => {
                if self.closed.load(Ordering::SeqCst) {
                    return EnqueueResult::rejected("QUEUE_CLOSED", true);
                }
                EnqueueResult::rejected("QUEUE_CAPACITY_TIMEOUT", true)
            }
            Ok(Err(_)) => EnqueueResult::rejected("QUEUE_UNAVAILABLE", true),
            Ok(Ok(permit)) => {
                if self.closed.load(Ordering::SeqCst) {
                    return EnqueueResult::rejected("QUEUE_CLOSED", true);
                }
                if !alive.load(Ordering::SeqCst) {
                    return EnqueueResult::rejected("QUEUE_UNAVAILABLE", true);
                }
                if let Some(guard) = admission_guard {
                    if let Some(rej) = guard() {
                        return rej;
                    }
                }
                queued_count.fetch_add(1, Ordering::SeqCst);
                unfinished.fetch_add(1, Ordering::SeqCst);
                *last_activity.lock().await = Instant::now();
                permit.send(payload);
                EnqueueResult::accepted()
            }
        }
    }

    #[allow(clippy::type_complexity)]
    async fn get_or_create_queue(
        &self,
        key: QueueKey,
    ) -> Option<(
        mpsc::Sender<QueuePayload>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<Mutex<Instant>>,
        Arc<AtomicBool>,
    )> {
        let mut map = self.queues.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        if let Some(state) = map.get(&key) {
            if state.alive.load(Ordering::SeqCst) {
                return Some((
                    state.tx.clone(),
                    state.queued_count.clone(),
                    state.unfinished.clone(),
                    state.last_activity.clone(),
                    state.alive.clone(),
                ));
            }
        }

        let (tx, mut rx) = mpsc::channel::<QueuePayload>(self.queue_maxsize);
        let now = Instant::now();
        let last_activity = Arc::new(Mutex::new(now));
        let queued_count = Arc::new(AtomicUsize::new(0));
        let unfinished = Arc::new(AtomicUsize::new(0));
        let processed_count = Arc::new(AtomicU64::new(0));
        let drained_notify = Arc::new(Notify::new());
        let alive = Arc::new(AtomicBool::new(true));

        let consumer = self.consumer.clone();
        let debounce_window = self.debounce_window;
        let task_key = key.clone();
        let task_last = last_activity.clone();
        let task_queued = queued_count.clone();
        let task_unfinished = unfinished.clone();
        let task_processed = processed_count.clone();
        let task_drained = drained_notify.clone();
        let task_alive = alive.clone();

        let handle = tokio::spawn(async move {
            let mut buffered_next: Option<QueuePayload> = None;

            loop {
                let first = match buffered_next.take() {
                    Some(p) => p,
                    None => match rx.recv().await {
                        Some(p) => {
                            task_queued.fetch_sub(1, Ordering::SeqCst);
                            p
                        }
                        None => break,
                    },
                };

                let mut batch = vec![first];
                if !debounce_window.is_zero() {
                    let deadline = tokio::time::Instant::now() + debounce_window;
                    let target_key = batch[0].get_debounce_key();
                    loop {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(rem, rx.recv()).await {
                            Ok(Some(next_item)) => {
                                task_queued.fetch_sub(1, Ordering::SeqCst);
                                if next_item.get_debounce_key() == target_key {
                                    batch.push(next_item);
                                } else {
                                    buffered_next = Some(next_item);
                                    break;
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }

                let batch_len = batch.len();
                if let Some(merged) = QueuePayload::merge(batch) {
                    let _ = consumer.handle(&task_key, merged).await;
                }
                *task_last.lock().await = Instant::now();
                task_processed.fetch_add(batch_len as u64, Ordering::SeqCst);
                let prev = task_unfinished.fetch_sub(batch_len, Ordering::SeqCst);
                if prev <= batch_len {
                    task_drained.notify_waiters();
                }
            }

            task_alive.store(false, Ordering::SeqCst);
            task_drained.notify_waiters();
        });

        let ret = (
            tx.clone(),
            queued_count.clone(),
            unfinished.clone(),
            last_activity.clone(),
            alive.clone(),
        );
        map.insert(
            key,
            QueueState {
                tx,
                handle,
                created_at: now,
                last_activity,
                queued_count,
                unfinished,
                processed_count,
                drained_notify,
                alive,
            },
        );
        Some(ret)
    }

    /// Wait until all accepted work (optionally filtered by `channel_id`) completes.
    pub async fn drain(&self, channel_id: Option<&str>, timeout: Duration) -> bool {
        let targets: Vec<(Arc<AtomicUsize>, Arc<Notify>)> = {
            let map = self.queues.lock().await;
            map.iter()
                .filter(|(k, _)| channel_id.is_none_or(|cid| k.channel_id == cid))
                .map(|(_, s)| (s.unfinished.clone(), s.drained_notify.clone()))
                .collect()
        };

        let wait_all = async {
            for (unfinished, notify) in targets {
                while unfinished.load(Ordering::SeqCst) > 0 {
                    let notified = notify.notified();
                    if unfinished.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    notified.await;
                }
            }
        };

        tokio::time::timeout(timeout, wait_all).await.is_ok()
    }

    /// Reap idle empty queues whose inactivity exceeds `idle_timeout`.
    pub async fn reap_idle_queues(&self) -> usize {
        let now = Instant::now();
        let mut to_stop = Vec::new();
        {
            let mut map = self.queues.lock().await;
            let mut idle_keys = Vec::new();
            for (key, state) in map.iter() {
                if state.unfinished.load(Ordering::SeqCst) == 0 {
                    let last = *state.last_activity.lock().await;
                    if now.saturating_duration_since(last) >= self.idle_timeout {
                        idle_keys.push(key.clone());
                    }
                }
            }
            for k in idle_keys {
                if let Some(state) = map.remove(&k) {
                    to_stop.push(state);
                }
            }
        }
        let count = to_stop.len();
        for state in to_stop {
            drop(state.tx);
            let _ = state.handle.await;
        }
        count
    }

    /// Stop all queues and consumer tasks cleanly.
    pub async fn stop_all(&self) -> Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        let states: Vec<QueueState> = {
            let mut map = self.queues.lock().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for state in states {
            state.alive.store(false, Ordering::SeqCst);
            drop(state.tx);
            if tokio::time::timeout(Duration::from_secs(5), state.handle)
                .await
                .is_err()
            {
                return Err(QwenPawError::Channel(
                    "Queue shutdown timed out waiting for consumer".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Snapshot live metrics for every active queue.
    pub async fn get_metrics(&self) -> QueueMetrics {
        let now = Instant::now();
        let map = self.queues.lock().await;
        let mut entries = Vec::with_capacity(map.len());
        for (key, state) in map.iter() {
            let last = *state.last_activity.lock().await;
            entries.push(QueueMetricEntry {
                channel_id: key.channel_id.clone(),
                session_id: key.session_id.clone(),
                priority_level: key.priority_level,
                qsize: state.queued_count.load(Ordering::SeqCst),
                unfinished: state.unfinished.load(Ordering::SeqCst),
                processed_count: state.processed_count.load(Ordering::SeqCst),
                age_seconds: now
                    .saturating_duration_since(state.created_at)
                    .as_secs_f64(),
                idle_seconds: now.saturating_duration_since(last).as_secs_f64(),
            });
        }
        QueueMetrics {
            total_queues: entries.len(),
            queues: entries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CollectingConsumer {
        received: Arc<Mutex<Vec<(QueueKey, QueuePayload)>>>,
        delay: Duration,
    }

    #[async_trait]
    impl QueueConsumer for CollectingConsumer {
        async fn handle(&self, key: &QueueKey, payload: QueuePayload) -> Result<()> {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.received.lock().await.push((key.clone(), payload));
            Ok(())
        }
    }

    #[tokio::test]
    async fn unified_queue_merges_debounced_messages_and_reports_metrics() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let consumer = Arc::new(CollectingConsumer {
            received: received.clone(),
            delay: Duration::ZERO,
        });
        let qm = UnifiedQueueManager::new(consumer).with_debounce_window(Duration::from_millis(40));

        qm.enqueue(
            "telegram",
            "sess-1",
            20,
            QueuePayload::new(
                "telegram",
                "sess-1",
                "u1",
                vec![ContentBlock::text("part1")],
            ),
        )
        .await
        .unwrap();
        qm.enqueue(
            "telegram",
            "sess-1",
            20,
            QueuePayload::new(
                "telegram",
                "sess-1",
                "u1",
                vec![ContentBlock::text("part2")],
            ),
        )
        .await
        .unwrap();

        assert!(qm.drain(Some("telegram"), Duration::from_secs(2)).await);
        let items = received.lock().await;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].1.content_parts.len(), 2);

        let metrics = qm.get_metrics().await;
        assert_eq!(metrics.total_queues, 1);
        assert_eq!(metrics.queues[0].processed_count, 2);

        qm.stop_all().await.unwrap();
    }

    #[tokio::test]
    async fn unified_queue_enforces_backpressure_and_closed_rejection() {
        let received = Arc::new(Mutex::new(Vec::new()));
        let consumer = Arc::new(CollectingConsumer {
            received: received.clone(),
            delay: Duration::from_millis(120),
        });
        let qm = UnifiedQueueManager::new(consumer).with_maxsize(1);

        // First accepted into consumer, second occupies the single slot, third hits timeout!
        let r1 = qm
            .admit(
                "slack",
                "s1",
                0,
                QueuePayload::new("slack", "s1", "u1", vec![ContentBlock::text("1")]),
                Duration::from_millis(50),
                None,
            )
            .await;
        assert!(r1.accepted);

        // Give consumer a tick to dequeue item 1, then saturate channel capacity=1
        tokio::time::sleep(Duration::from_millis(10)).await;
        let r2 = qm
            .admit(
                "slack",
                "s1",
                0,
                QueuePayload::new("slack", "s1", "u1", vec![ContentBlock::text("2")]),
                Duration::from_millis(50),
                None,
            )
            .await;
        assert!(r2.accepted);

        let r3 = qm
            .admit(
                "slack",
                "s1",
                0,
                QueuePayload::new("slack", "s1", "u1", vec![ContentBlock::text("3")]),
                Duration::from_millis(20),
                None,
            )
            .await;
        assert!(!r3.accepted);
        assert_eq!(r3.reason_code.as_deref(), Some("QUEUE_CAPACITY_TIMEOUT"));

        assert!(qm.drain(None, Duration::from_secs(2)).await);
        qm.stop_all().await.unwrap();

        let after_close = qm
            .admit(
                "slack",
                "s1",
                0,
                QueuePayload::new("slack", "s1", "u1", vec![]),
                Duration::from_millis(50),
                None,
            )
            .await;
        assert!(!after_close.accepted);
        assert_eq!(after_close.reason_code.as_deref(), Some("QUEUE_CLOSED"));
    }
}
