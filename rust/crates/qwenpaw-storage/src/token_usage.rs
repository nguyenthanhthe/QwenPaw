//! Atomic token usage persistence, write-behind buffering, and summary queries
//! matching `token_usage/{storage,buffer,manager}.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use qwenpaw_types::{
    QwenPawError, Result, TokenUsageByModel, TokenUsageRecord, TokenUsageStats, TokenUsageSummary,
    UsageEvent,
};
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::io::{with_file_lock, write_json_atomic};

/// Atomic JSON storage for `token_usage.json`.
#[derive(Debug, Clone)]
pub struct TokenUsageStorage {
    path: PathBuf,
}

impl TokenUsageStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the raw nested token usage map, returning an empty map if missing or corrupted.
    pub fn load_data(&self) -> Map<String, Value> {
        if !self.path.exists() {
            return Map::new();
        }
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Map::new();
        };
        if raw.trim().is_empty() {
            return Map::new();
        }
        match serde_json::from_str::<Value>(&raw) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    }

    /// Atomically persist the nested token usage map to disk.
    pub fn save_data_sync(&self, data: &Map<String, Value>) -> Result<()> {
        with_file_lock(&self.path, || write_json_atomic(&self.path, data))
    }
}

/// Apply one [`UsageEvent`] into the canonical `date -> agent_id -> provider_id -> model` JSON tree.
fn apply_event_to_map(data: &mut Map<String, Value>, ev: &UsageEvent) {
    let agent_key = if ev.agent_id.is_empty() {
        "default"
    } else {
        ev.agent_id.as_str()
    };
    let date_obj = data
        .entry(ev.date_str.clone())
        .or_insert_with(|| Value::Object(Map::new()));
    if !date_obj.is_object() {
        *date_obj = Value::Object(Map::new());
    }
    let Some(date_map) = date_obj.as_object_mut() else {
        return;
    };

    let agent_obj = date_map
        .entry(agent_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !agent_obj.is_object() {
        *agent_obj = Value::Object(Map::new());
    }
    let Some(agent_map) = agent_obj.as_object_mut() else {
        return;
    };

    let provider_obj = agent_map
        .entry(ev.provider_id.clone())
        .or_insert_with(|| Value::Object(Map::new()));
    if !provider_obj.is_object() {
        *provider_obj = Value::Object(Map::new());
    }
    let Some(provider_map) = provider_obj.as_object_mut() else {
        return;
    };

    let model_obj = provider_map
        .entry(ev.model_name.clone())
        .or_insert_with(|| {
            json!({
                "prompt_tokens": 0u64,
                "completion_tokens": 0u64,
                "cache_read_tokens": 0u64,
                "cache_write_tokens": 0u64,
                "cache_eligible_input_tokens": 0u64,
                "cache_observed_calls": 0u64,
                "call_count": 0u64,
                "last_updated": ev.now_iso,
            })
        });
    if let Some(m) = model_obj.as_object_mut() {
        add_u64(m, "prompt_tokens", ev.prompt_tokens);
        add_u64(m, "completion_tokens", ev.completion_tokens);
        add_u64(m, "cache_read_tokens", ev.cache_read_tokens);
        add_u64(m, "cache_write_tokens", ev.cache_write_tokens);
        add_u64(
            m,
            "cache_eligible_input_tokens",
            ev.cache_eligible_input_tokens,
        );
        if ev.cache_observed {
            add_u64(m, "cache_observed_calls", 1);
        }
        add_u64(m, "call_count", 1);
        m.insert(
            "last_updated".to_string(),
            Value::String(ev.now_iso.clone()),
        );
    }
}

fn add_u64(map: &mut Map<String, Value>, key: &str, delta: u64) {
    let prev = map.get(key).and_then(Value::as_u64).unwrap_or(0);
    map.insert(key.to_string(), Value::from(prev.saturating_add(delta)));
}

/// Write-behind buffer accumulating [`UsageEvent`]s and flushing periodically to disk.
#[derive(Debug, Clone)]
pub struct TokenUsageBuffer {
    storage: TokenUsageStorage,
    pending: Arc<Mutex<Vec<UsageEvent>>>,
    stop_tx: Arc<Mutex<Option<watch::Sender<bool>>>>,
    flusher: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl TokenUsageBuffer {
    pub fn new(storage: TokenUsageStorage) -> Self {
        Self {
            storage,
            pending: Arc::new(Mutex::new(Vec::new())),
            stop_tx: Arc::new(Mutex::new(None)),
            flusher: Arc::new(Mutex::new(None)),
        }
    }

    /// Enqueue one usage event in memory without blocking on disk I/O.
    pub fn enqueue(&self, event: UsageEvent) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.push(event);
        }
    }

    /// Flush all currently buffered events atomically to disk. Returns number of flushed events.
    pub fn flush_now(&self) -> Result<usize> {
        let drained: Vec<UsageEvent> = {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| QwenPawError::Storage("token buffer mutex poisoned".to_string()))?;
            if guard.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut *guard)
        };
        let count = drained.len();
        let write_res = with_file_lock(self.storage.path(), || {
            let mut data = self.storage.load_data();
            for ev in &drained {
                apply_event_to_map(&mut data, ev);
            }
            write_json_atomic(self.storage.path(), &data)
        });
        if let Err(err) = write_res {
            // Re-queue events on failure so usage is never dropped.
            if let Ok(mut guard) = self.pending.lock() {
                let mut restored = drained;
                restored.append(&mut *guard);
                *guard = restored;
            }
            return Err(err);
        }
        Ok(count)
    }

    /// Return the merged view of on-disk data plus all unflushed in-memory events.
    pub fn get_merged_data(&self) -> Result<Map<String, Value>> {
        let mut data = self.storage.load_data();
        let snapshot: Vec<UsageEvent> = self
            .pending
            .lock()
            .map_err(|_| QwenPawError::Storage("token buffer mutex poisoned".to_string()))?
            .clone();
        for ev in &snapshot {
            apply_event_to_map(&mut data, ev);
        }
        Ok(data)
    }

    /// Start a background Tokio task flushing every `interval`.
    pub fn start(&self, interval: Duration) {
        let Ok(mut slot) = self.flusher.lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let (tx, mut rx) = watch::channel(false);
        if let Ok(mut stop_slot) = self.stop_tx.lock() {
            *stop_slot = Some(tx);
        }
        let buf = self.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                if *rx.borrow() {
                    let _ = buf.flush_now();
                    break;
                }
                tokio::select! {
                    _ = ticker.tick() => {
                        let _ = buf.flush_now();
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            let _ = buf.flush_now();
                            break;
                        }
                    }
                }
            }
        });
        *slot = Some(handle);
    }

    /// Stop any running background flush task and perform a final flush.
    pub async fn stop(&self) -> Result<()> {
        if let Ok(mut stop_slot) = self.stop_tx.lock() {
            if let Some(tx) = stop_slot.take() {
                let _ = tx.send(true);
            }
        }
        let handle = self.flusher.lock().ok().and_then(|mut s| s.take());
        if let Some(h) = handle {
            let _ = h.await;
        }
        self.flush_now()?;
        Ok(())
    }
}

/// High-level token usage recorder and query manager matching `TokenUsageManager`.
#[derive(Debug, Clone)]
pub struct TokenUsageManager {
    buffer: TokenUsageBuffer,
}

impl TokenUsageManager {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            buffer: TokenUsageBuffer::new(TokenUsageStorage::new(path)),
        }
    }

    pub fn buffer(&self) -> &TokenUsageBuffer {
        &self.buffer
    }

    pub fn start(&self, flush_interval: Duration) {
        self.buffer.start(flush_interval);
    }

    pub async fn stop(&self) -> Result<()> {
        self.buffer.stop().await
    }

    /// Record a usage observation into the write buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        provider_id: impl Into<String>,
        model_name: impl Into<String>,
        prompt_tokens: u64,
        completion_tokens: u64,
        cache_read_tokens: u64,
        cache_write_tokens: u64,
        cache_eligible_input_tokens: u64,
        cache_observed: bool,
        agent_id: Option<&str>,
        at_date: Option<&str>,
    ) {
        let now = Utc::now();
        let date_str = at_date
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| now.format("%Y-%m-%d").to_string());
        self.buffer.enqueue(UsageEvent {
            provider_id: provider_id.into(),
            model_name: model_name.into(),
            prompt_tokens,
            completion_tokens,
            date_str,
            now_iso: now.to_rfc3339(),
            cache_read_tokens,
            cache_write_tokens,
            cache_eligible_input_tokens,
            cache_observed,
            agent_id: agent_id.unwrap_or("default").to_string(),
        });
    }

    /// Extract flat [`TokenUsageRecord`] rows matching optional date/model/provider/agent filters.
    pub fn get_details(
        &self,
        start_date: Option<&str>,
        end_date: Option<&str>,
        model_name: Option<&str>,
        provider_id: Option<&str>,
        agent_id: Option<&str>,
    ) -> Result<Vec<TokenUsageRecord>> {
        let data = self.buffer.get_merged_data()?;
        let mut records = Vec::new();
        for (date_str, date_val) in &data {
            if let Some(start) = start_date {
                if date_str.as_str() < start {
                    continue;
                }
            }
            if let Some(end) = end_date {
                if date_str.as_str() > end {
                    continue;
                }
            }
            let Some(level1) = date_val.as_object() else {
                continue;
            };
            for (k1, v1) in level1 {
                let Some(m1) = v1.as_object() else {
                    continue;
                };
                // Detect whether `m1` is `provider -> model -> stats` (v2 with agent_id)
                // or legacy `model -> stats` (v1 without agent_id).
                let is_legacy_provider = m1
                    .values()
                    .next()
                    .and_then(Value::as_object)
                    .is_some_and(|inner| inner.contains_key("prompt_tokens"));

                if is_legacy_provider {
                    let prov = k1.as_str();
                    if provider_id.is_some_and(|p| p != prov) {
                        continue;
                    }
                    if agent_id.is_some_and(|a| a != "default") {
                        continue;
                    }
                    for (model, stats_val) in m1 {
                        if model_name.is_some_and(|m| m != model.as_str()) {
                            continue;
                        }
                        if let Some(rec) = parse_record(date_str, None, prov, model, stats_val) {
                            records.push(rec);
                        }
                    }
                } else {
                    let ag = k1.as_str();
                    if agent_id.is_some_and(|a| a != ag) {
                        continue;
                    }
                    for (prov, prov_val) in m1 {
                        if provider_id.is_some_and(|p| p != prov.as_str()) {
                            continue;
                        }
                        let Some(models_map) = prov_val.as_object() else {
                            continue;
                        };
                        for (model, stats_val) in models_map {
                            if model_name.is_some_and(|m| m != model.as_str()) {
                                continue;
                            }
                            if let Some(rec) =
                                parse_record(date_str, Some(ag.to_string()), prov, model, stats_val)
                            {
                                records.push(rec);
                            }
                        }
                    }
                }
            }
        }
        records.sort_by(|a, b| {
            a.date
                .cmp(&b.date)
                .then_with(|| a.provider_id.cmp(&b.provider_id))
                .then_with(|| a.model.cmp(&b.model))
        });
        Ok(records)
    }

    /// Compute aggregated [`TokenUsageSummary`] across matching records.
    pub fn get_summary(
        &self,
        start_date: Option<&str>,
        end_date: Option<&str>,
        model_name: Option<&str>,
        provider_id: Option<&str>,
        agent_id: Option<&str>,
    ) -> Result<TokenUsageSummary> {
        let records = self.get_details(start_date, end_date, model_name, provider_id, agent_id)?;
        let mut summary = TokenUsageSummary::default();
        let mut by_model: BTreeMap<String, TokenUsageByModel> = BTreeMap::new();
        let mut by_date: BTreeMap<String, TokenUsageStats> = BTreeMap::new();

        for rec in &records {
            summary.total_prompt_tokens = summary
                .total_prompt_tokens
                .saturating_add(rec.prompt_tokens);
            summary.total_completion_tokens = summary
                .total_completion_tokens
                .saturating_add(rec.completion_tokens);
            summary.total_cache_read_tokens = summary
                .total_cache_read_tokens
                .saturating_add(rec.cache_read_tokens);
            summary.total_cache_write_tokens = summary
                .total_cache_write_tokens
                .saturating_add(rec.cache_write_tokens);
            summary.total_cache_eligible_input_tokens = summary
                .total_cache_eligible_input_tokens
                .saturating_add(rec.cache_eligible_input_tokens);
            summary.cache_observed_calls = summary
                .cache_observed_calls
                .saturating_add(rec.cache_observed_calls);
            summary.total_calls = summary.total_calls.saturating_add(rec.call_count);

            let model_key = format!("{}:{}", rec.provider_id, rec.model);
            let model_entry = by_model
                .entry(model_key)
                .or_insert_with(|| TokenUsageByModel {
                    provider_id: rec.provider_id.clone(),
                    model: rec.model.clone(),
                    ..TokenUsageByModel::default()
                });
            model_entry.prompt_tokens = model_entry.prompt_tokens.saturating_add(rec.prompt_tokens);
            model_entry.completion_tokens = model_entry
                .completion_tokens
                .saturating_add(rec.completion_tokens);
            model_entry.cache_read_tokens = model_entry
                .cache_read_tokens
                .saturating_add(rec.cache_read_tokens);
            model_entry.cache_write_tokens = model_entry
                .cache_write_tokens
                .saturating_add(rec.cache_write_tokens);
            model_entry.cache_eligible_input_tokens = model_entry
                .cache_eligible_input_tokens
                .saturating_add(rec.cache_eligible_input_tokens);
            model_entry.cache_observed_calls = model_entry
                .cache_observed_calls
                .saturating_add(rec.cache_observed_calls);
            model_entry.call_count = model_entry.call_count.saturating_add(rec.call_count);

            by_date
                .entry(rec.date.clone())
                .or_default()
                .add_assign(&rec.stats());
        }

        summary.cache_hit_rate = if summary.total_cache_eligible_input_tokens > 0 {
            Some(
                summary.total_cache_read_tokens as f64
                    / summary.total_cache_eligible_input_tokens as f64,
            )
        } else {
            None
        };
        summary.by_model = by_model;
        summary.by_date = by_date;
        Ok(summary)
    }
}

fn parse_record(
    date: &str,
    agent_id: Option<String>,
    provider_id: &str,
    model: &str,
    val: &Value,
) -> Option<TokenUsageRecord> {
    let obj = val.as_object()?;
    Some(TokenUsageRecord {
        prompt_tokens: obj
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        completion_tokens: obj
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_read_tokens: obj
            .get("cache_read_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_write_tokens: obj
            .get("cache_write_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_eligible_input_tokens: obj
            .get("cache_eligible_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cache_observed_calls: obj
            .get("cache_observed_calls")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        call_count: obj.get("call_count").and_then(Value::as_u64).unwrap_or(0),
        date: date.to_string(),
        provider_id: provider_id.to_string(),
        model: model.to_string(),
        agent_id,
    })
}
