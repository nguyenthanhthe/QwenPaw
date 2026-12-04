//! Memory backend registry and proactive conversation memory triggers.
//!
//! Mirrors `src/qwenpaw/memory/registry.py` and
//! `src/qwenpaw/agents/memory/proactive/proactive_{types,trigger}.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use qwenpaw_types::{Message, QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::MemoryBackendInfo;

/// One core or plugin-owned memory backend registration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryBackendRegistration {
    pub plugin_id: String,
    pub backend_id: String,
    pub label: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Thread-safe owner-aware memory backend registry matching `/api/agents/memory/backends`.
#[derive(Debug)]
pub struct MemoryBackendRegistry {
    inner: RwLock<RegistryState>,
}

#[derive(Debug, Default)]
struct RegistryState {
    registrations: BTreeMap<String, MemoryBackendRegistration>,
    unloading_owners: BTreeSet<String>,
    active_agents_by_owner: HashMap<String, BTreeSet<String>>,
}

impl Default for MemoryBackendRegistry {
    fn default() -> Self {
        Self::with_builtin_defaults()
    }
}

impl MemoryBackendRegistry {
    /// Construct an empty registry.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RegistryState::default()),
        }
    }

    /// Construct a registry pre-populated with QwenPaw's built-in `"remelight"` and `"dummy"` backends.
    pub fn with_builtin_defaults() -> Self {
        let registry = Self::new();
        let _ = registry.register_backend(
            "core",
            "remelight",
            "ReMe Light",
            BTreeMap::from([("supports_tags".into(), Value::Bool(true))]),
        );
        let _ = registry.register_backend("core", "dummy", "Dummy", BTreeMap::new());
        registry
    }

    fn normalize_id(backend_id: &str) -> Result<String> {
        let norm = backend_id.trim().to_lowercase();
        if norm.is_empty() {
            return Err(QwenPawError::Config(
                "Memory backend id must not be empty".into(),
            ));
        }
        Ok(norm)
    }

    /// Register a core or plugin memory backend.
    pub fn register_backend(
        &self,
        plugin_id: impl Into<String>,
        backend_id: &str,
        label: impl Into<String>,
        metadata: BTreeMap<String, Value>,
    ) -> Result<MemoryBackendRegistration> {
        let plugin_id = plugin_id.into();
        let normalized = Self::normalize_id(backend_id)?;
        let label_str = label.into();
        let reg = MemoryBackendRegistration {
            plugin_id: plugin_id.clone(),
            backend_id: normalized.clone(),
            label: if label_str.is_empty() {
                normalized.clone()
            } else {
                label_str
            },
            metadata,
        };
        let mut guard = self
            .inner
            .write()
            .map_err(|_| QwenPawError::Storage("memory registry lock poisoned".into()))?;
        if guard.unloading_owners.contains(&plugin_id) {
            return Err(QwenPawError::Config(format!(
                "Plugin '{plugin_id}' is being unloaded"
            )));
        }
        if let Some(existing) = guard.registrations.get(&normalized) {
            if existing.plugin_id == plugin_id {
                return Ok(existing.clone());
            }
            return Err(QwenPawError::Config(format!(
                "Memory backend '{normalized}' is already registered by '{}'",
                existing.plugin_id
            )));
        }
        guard.registrations.insert(normalized, reg.clone());
        Ok(reg)
    }

    /// Look up one registered backend (returns `None` if unknown or unloading).
    pub fn get(&self, backend_id: &str) -> Option<MemoryBackendRegistration> {
        let norm = Self::normalize_id(backend_id).ok()?;
        let guard = self.inner.read().ok()?;
        let reg = guard.registrations.get(&norm)?;
        if guard.unloading_owners.contains(&reg.plugin_id) {
            None
        } else {
            Some(reg.clone())
        }
    }

    /// List all currently available backend IDs.
    pub fn list_registered(&self) -> Vec<String> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .registrations
            .values()
            .filter(|r| !guard.unloading_owners.contains(&r.plugin_id))
            .map(|r| r.backend_id.clone())
            .collect()
    }

    /// Describe available memory backends for `GET /api/agents/memory/backends`.
    pub fn describe(&self) -> Vec<MemoryBackendInfo> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .registrations
            .values()
            .filter(|r| !guard.unloading_owners.contains(&r.plugin_id))
            .map(|r| MemoryBackendInfo {
                id: r.backend_id.clone(),
                label: r.label.clone(),
                source: if r.plugin_id == "core" {
                    "core".to_string()
                } else {
                    format!("plugin:{}", r.plugin_id)
                },
                available: true,
                metadata: r.metadata.clone(),
            })
            .collect()
    }

    /// Mark an agent as actively using `plugin_id`'s backend.
    pub fn track_agent(&self, plugin_id: &str, agent_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard
                .active_agents_by_owner
                .entry(plugin_id.to_string())
                .or_default()
                .insert(agent_id.to_string());
        }
    }

    /// Release an agent's active claim on `plugin_id`'s backend.
    pub fn release_agent(&self, plugin_id: &str, agent_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(set) = guard.active_agents_by_owner.get_mut(plugin_id) {
                set.remove(agent_id);
                if set.is_empty() {
                    guard.active_agents_by_owner.remove(plugin_id);
                }
            }
        }
    }

    /// Reserve unload of `plugin_id`; returns active agent IDs blocking unload if any.
    pub fn begin_owner_unload(&self, plugin_id: &str) -> Vec<String> {
        let Ok(mut guard) = self.inner.write() else {
            return Vec::new();
        };
        let in_use: Vec<String> = guard
            .active_agents_by_owner
            .get(plugin_id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        if in_use.is_empty() {
            guard.unloading_owners.insert(plugin_id.to_string());
        }
        in_use
    }

    /// Abort a reserved unload.
    pub fn cancel_owner_unload(&self, plugin_id: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.unloading_owners.remove(plugin_id);
        }
    }

    /// Unregister all backends owned by `plugin_id`.
    pub fn unregister_owner(&self, plugin_id: &str) -> Vec<String> {
        let Ok(mut guard) = self.inner.write() else {
            return Vec::new();
        };
        let removed: Vec<String> = guard
            .registrations
            .iter()
            .filter(|(_, r)| r.plugin_id == plugin_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &removed {
            guard.registrations.remove(key);
        }
        guard.unloading_owners.remove(plugin_id);
        guard.active_agents_by_owner.remove(plugin_id);
        removed
    }
}

/// Configuration for proactive conversation mode per session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProactiveConfig {
    pub enabled: bool,
    pub idle_minutes: u64,
    pub last_user_interaction: Option<DateTime<Utc>>,
    pub running_task_id: Option<String>,
    pub mode_enabled_time: Option<DateTime<Utc>>,
    pub last_trigger_attempt: Option<DateTime<Utc>>,
}

impl Default for ProactiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_minutes: 30,
            last_user_interaction: None,
            running_task_id: None,
            mode_enabled_time: None,
            last_trigger_attempt: None,
        }
    }
}

/// Task extracted from memory context for proactive follow-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProactiveTask {
    pub task: String,
    pub query: String,
    pub priority: i32,
    pub reason: String,
}

/// Result of executing one proactive query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProactiveQueryResult {
    pub query: String,
    pub success: bool,
    pub data: Option<String>,
    pub error: Option<String>,
}

/// Thread-safe trigger evaluator tracking idle thresholds and cooldowns per session.
#[derive(Debug, Default)]
pub struct ProactiveMemoryTrigger {
    sessions: RwLock<HashMap<String, ProactiveConfig>>,
}

impl ProactiveMemoryTrigger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable proactive memory mode for `session_id`.
    pub fn enable_session(&self, session_id: impl Into<String>, idle_minutes: u64) -> String {
        let now = Utc::now();
        let cfg = ProactiveConfig {
            enabled: true,
            idle_minutes,
            last_user_interaction: Some(now),
            running_task_id: None,
            mode_enabled_time: Some(now),
            last_trigger_attempt: None,
        };
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(session_id.into(), cfg);
        }
        format!("Proactive mode enabled with {idle_minutes} minute idle threshold.")
    }

    /// Disable proactive memory mode for `session_id`.
    pub fn disable_session(&self, session_id: &str) -> String {
        if let Ok(mut guard) = self.sessions.write() {
            guard.remove(session_id);
        }
        "Proactive mode disabled.".to_string()
    }

    /// Record a user interaction timestamp for `session_id`.
    pub fn record_user_interaction(&self, session_id: &str, at: DateTime<Utc>) {
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(cfg) = guard.get_mut(session_id) {
                cfg.last_user_interaction = Some(at);
            }
        }
    }

    /// Retrieve current proactive config for `session_id`.
    pub fn get(&self, session_id: &str) -> Option<ProactiveConfig> {
        self.sessions
            .read()
            .ok()
            .and_then(|g| g.get(session_id).cloned())
    }

    /// Evaluate whether `session_id` satisfies idle, mode-enable, and 60s cooldown gates.
    pub fn should_trigger(&self, session_id: &str, now: DateTime<Utc>) -> bool {
        let Some(cfg) = self.get(session_id) else {
            return false;
        };
        if !cfg.enabled || cfg.running_task_id.is_some() {
            return false;
        }
        if let Some(last_attempt) = cfg.last_trigger_attempt {
            if (now - last_attempt).num_seconds() <= 60 {
                return false;
            }
        }
        let Some(last_interaction) = cfg.last_user_interaction else {
            return false;
        };
        let threshold_secs = (cfg.idle_minutes as i64) * 60;
        if (now - last_interaction).num_seconds() < threshold_secs {
            return false;
        }
        if let Some(enabled_at) = cfg.mode_enabled_time {
            if (now - enabled_at).num_seconds() < threshold_secs {
                return false;
            }
        }
        true
    }

    /// Mark a proactive trigger attempt as active.
    pub fn mark_triggered(&self, session_id: &str, task_id: impl Into<String>, at: DateTime<Utc>) {
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(cfg) = guard.get_mut(session_id) {
                cfg.running_task_id = Some(task_id.into());
                cfg.last_trigger_attempt = Some(at);
            }
        }
    }

    /// Clear the active running task marker once proactive execution finishes.
    pub fn complete_trigger(&self, session_id: &str) {
        if let Ok(mut guard) = self.sessions.write() {
            if let Some(cfg) = guard.get_mut(session_id) {
                cfg.running_task_id = None;
            }
        }
    }

    /// Return `true` if the last message in `messages` contains the `[PROACTIVE]` marker.
    pub fn is_last_message_proactive(messages: &[Message]) -> bool {
        messages
            .last()
            .is_some_and(|m| m.text_content().contains("[PROACTIVE]"))
    }
}
