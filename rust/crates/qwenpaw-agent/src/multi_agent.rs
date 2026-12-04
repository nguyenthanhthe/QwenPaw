//! Multi-agent management (`MultiAgentManager`) with lazy workspace loading,
//! agent CRUD/ordering/pinning, `PROFILE.md` summary extraction, and
//! `qwenpaw_tools::AgentToolBridge` inter-agent / subagent orchestration.
//!
//! Mirrors `src/qwenpaw/app/multi_agent_manager.py`,
//! `src/qwenpaw/services/agent_setup.py`, and `src/qwenpaw/app/routers/agents.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use qwenpaw_config::{
    build_fallback_agent_profile_config, generate_short_agent_id, sanitize_agent_id,
    validate_agent_id, AgentProfileConfig, AgentProfileRef, Config, ConfigStore, ModelSlotConfig,
    ThinkingLevel,
};
use qwenpaw_providers::ChatModel;
use qwenpaw_sandbox::PortablePtySpawner;
use qwenpaw_security::SecretStore;
use qwenpaw_tools::{AgentToolBridge, Toolkit};
use qwenpaw_types::constants::{
    resolve_secret_dir, resolve_working_dir, BUILTIN_QA_AGENT_ID, BUILTIN_QA_AGENT_NAME,
    LEGACY_QA_AGENT_ID,
};
use qwenpaw_types::{AgentRequest, Message, QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::acp::{AcpContentBlock, AcpRunTurnRequest, AcpService, AcpTurnOutcome};
use crate::bridges::SecurityValueCipher;
use crate::prompt::{copy_workspace_md_files, ensure_workspace_md_file, normalize_agent_language};
use crate::react::AgentRuntime;
use crate::types::{
    AgentListResponse, AgentRuntimeStatus, AgentStartupStatus, AgentSummary, BackendCatalogEntry,
    BackendCatalogResponse,
};
use crate::workspace::{extract_assistant_text_from_events, TaskTracker, Workspace};

// ---------------------------------------------------------------------------
// CreateAgentInput & Ordering / Profile Helpers
// ---------------------------------------------------------------------------

/// Input specification for [`MultiAgentManager::create_agent`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateAgentInput {
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub workspace_dir: Option<String>,
    pub language: Option<String>,
    #[serde(default = "default_qwenpaw_backend")]
    pub backend: String,
    #[serde(default)]
    pub backend_settings: BTreeMap<String, Value>,
    pub active_model: Option<ModelSlotConfig>,
    pub subagent_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub thinking_level: ThinkingLevel,
    pub thinking_budget: Option<u32>,
    #[serde(default)]
    pub skill_names: Vec<String>,
}

fn default_qwenpaw_backend() -> String {
    "qwenpaw".to_string()
}

/// Return a deduplicated order covering every configured agent ID in `config`.
pub fn normalized_agent_order(config: &Config) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for id in &config.agents.agent_order {
        if config.agents.profiles.contains_key(id) && seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }
    for id in config.agents.profiles.keys() {
        if seen.insert(id.clone()) {
            ordered.push(id.clone());
        }
    }
    ordered
}

/// Group an agent order by `"default"`, then pinned custom agents, then unpinned custom agents.
pub fn group_agent_order(config: &Config, ordered_ids: &[String]) -> Vec<String> {
    let mut default_ids = Vec::new();
    let mut pinned_ids = Vec::new();
    let mut regular_ids = Vec::new();
    for id in ordered_ids {
        if id == "default" {
            default_ids.push(id.clone());
        } else if config.agents.profiles.get(id).is_some_and(|p| p.pinned) {
            pinned_ids.push(id.clone());
        } else {
            regular_ids.push(id.clone());
        }
    }
    default_ids.extend(pinned_ids);
    default_ids.extend(regular_ids);
    default_ids
}

/// Extract up to 200 chars of identity description from `<workspace>/PROFILE.md`
/// (`## Identity` or `## 身份`), mirroring `routers/agents.py::_read_profile_description`.
pub fn read_profile_description(workspace_dir: &Path) -> String {
    let profile_path = workspace_dir.join("PROFILE.md");
    let Ok(raw) = fs::read_to_string(profile_path) else {
        return String::new();
    };
    let mut lines = Vec::new();
    let mut in_identity = false;
    for line in raw.trim().lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("## 身份") || trimmed.starts_with("## Identity") {
            in_identity = true;
            continue;
        }
        if in_identity {
            if trimmed.starts_with("##") {
                break;
            }
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                lines.push(trimmed);
            }
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        lines.join(" ").chars().take(200).collect()
    }
}

/// Default agent description matching `src/qwenpaw/app/migration.py::_do_migrate_legacy_workspace`.
pub const DEFAULT_AGENT_MIGRATED_DESCRIPTION: &str =
    "Default QwenPaw agent (migrated from legacy config)";

/// Built-in QA agent description matching `src/qwenpaw/agents/templates.py::QA_TEMPLATE_DESCRIPTION`.
pub const QA_TEMPLATE_DESCRIPTION: &str = "Builtin Q&A helper for QwenPaw setup, local config under QWENPAW_WORKING_DIR, and documentation. Prefer reading files before answering; use absolute paths for code outside this workspace.";

fn initialize_workspace_dirs_and_json(workspace_dir: &Path) -> Result<()> {
    fs::create_dir_all(workspace_dir)?;
    fs::create_dir_all(workspace_dir.join("sessions"))?;
    fs::create_dir_all(workspace_dir.join("memory"))?;
    fs::create_dir_all(workspace_dir.join("skills"))?;

    let jobs_file = workspace_dir.join("jobs.json");
    if !jobs_file.exists() {
        fs::write(&jobs_file, "{\n  \"version\": 1,\n  \"jobs\": []\n}\n")?;
    }
    let chats_file = workspace_dir.join("chats.json");
    if !chats_file.exists() {
        fs::write(&chats_file, "{\n  \"version\": 1,\n  \"chats\": []\n}\n")?;
    }
    Ok(())
}

fn initialize_workspace_skeleton(
    workspace_dir: &Path,
    language: &str,
    md_template_id: Option<&str>,
) -> Result<()> {
    initialize_workspace_dirs_and_json(workspace_dir)?;
    copy_workspace_md_files(language, workspace_dir, md_template_id, true)?;
    ensure_workspace_md_file(workspace_dir, language, "HEARTBEAT.md")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// MultiAgentManager
// ---------------------------------------------------------------------------

/// Manages multiple agent [`Workspace`] instances with lazy loading, CRUD,
/// lifecycle management, and inter-agent [`AgentToolBridge`] execution.
pub struct MultiAgentManager {
    pub root_working_dir: PathBuf,
    pub secret_dir: PathBuf,
    pub config_store: ConfigStore,
    pub secret_store: Arc<SecretStore>,
    workspaces: tokio::sync::RwLock<HashMap<String, Arc<Workspace>>>,
    startup_statuses: RwLock<HashMap<String, AgentStartupStatus>>,
    pub task_tracker: Arc<TaskTracker>,
    default_override_model: RwLock<Option<Arc<dyn ChatModel>>>,
    pub acp_service: Arc<AcpService>,
    self_weak: RwLock<Weak<MultiAgentManager>>,
}

impl std::fmt::Debug for MultiAgentManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiAgentManager")
            .field("root_working_dir", &self.root_working_dir)
            .field("secret_dir", &self.secret_dir)
            .finish()
    }
}

impl Default for MultiAgentManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiAgentManager {
    /// Construct a manager using default `resolve_working_dir()` and `resolve_secret_dir()`.
    pub fn new() -> Self {
        let working = resolve_working_dir();
        let secret = resolve_secret_dir(&working);
        Self::with_dirs(working, secret)
    }

    /// Construct a manager rooted at custom `working_dir` and `secret_dir`.
    pub fn with_dirs(working_dir: impl Into<PathBuf>, secret_dir: impl Into<PathBuf>) -> Self {
        let root_working_dir = working_dir.into();
        let secret_dir = secret_dir.into();
        let secret_store = Arc::new(SecretStore::new(secret_dir.clone()));
        let cipher = Arc::new(SecurityValueCipher::new(Arc::clone(&secret_store)));
        let config_store = ConfigStore::new(&root_working_dir).with_cipher(cipher);
        Self {
            root_working_dir,
            secret_dir,
            config_store,
            secret_store,
            workspaces: tokio::sync::RwLock::new(HashMap::new()),
            startup_statuses: RwLock::new(HashMap::new()),
            task_tracker: Arc::new(TaskTracker::new()),
            default_override_model: RwLock::new(None),
            acp_service: Arc::new(AcpService::new(Arc::new(PortablePtySpawner::new()))),
            self_weak: RwLock::new(Weak::new()),
        }
    }

    /// Construct an `Arc<MultiAgentManager>` whose internal weak self-reference is
    /// pre-populated so lazy-loaded [`Workspace`] toolkits automatically receive
    /// `AgentToolBridge` wiring.
    pub fn open_in_dirs(
        working_dir: impl Into<PathBuf>,
        secret_dir: impl Into<PathBuf>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak| {
            let mut mgr = Self::with_dirs(working_dir, secret_dir);
            mgr.self_weak = RwLock::new(weak.clone());
            mgr
        })
    }

    /// Inject a pre-built `ChatModel` for loaded and future lazy-loaded workspaces (testing/headless).
    pub async fn set_override_model(&self, model: Arc<dyn ChatModel>) {
        if let Ok(mut g) = self.default_override_model.write() {
            *g = Some(Arc::clone(&model));
        }
        let loaded: Vec<Arc<Workspace>> = self.workspaces.read().await.values().cloned().collect();
        for ws in loaded {
            ws.set_model(Arc::clone(&model));
        }
    }

    /// Ensure the `"default"` agent profile and workspace exist on disk.
    ///
    /// Mirrors `migration.py::_do_ensure_default_agent` / `_do_migrate_legacy_workspace`:
    /// creates `workspaces/default/` with `sessions/`, `memory/`, `skills/`, `jobs.json`,
    /// `chats.json`, and `agent.json`, without seeding `.md` skeleton files.
    pub fn ensure_default_agent(&self) -> Result<AgentProfileRef> {
        let default_ws = self.root_working_dir.join("workspaces/default");
        self.config_store.mutate_config(|cfg| {
            if let Some(existing) = cfg.agents.profiles.get("default") {
                if !existing.workspace_dir.trim().is_empty() {
                    initialize_workspace_dirs_and_json(Path::new(&existing.workspace_dir))?;
                }
                return Ok(existing.clone());
            }
            initialize_workspace_dirs_and_json(&default_ws)?;
            let mut profile_cfg =
                build_fallback_agent_profile_config("default", &default_ws.to_string_lossy());
            profile_cfg.description = DEFAULT_AGENT_MIGRATED_DESCRIPTION.to_string();
            if !cfg.agents.language.trim().is_empty() {
                profile_cfg.language = normalize_agent_language(&cfg.agents.language).to_string();
            }
            self.config_store
                .save_agent_config(&default_ws, &profile_cfg)?;
            let agent_ref = AgentProfileRef {
                id: "default".to_string(),
                workspace_dir: default_ws.to_string_lossy().into_owned(),
                enabled: true,
                pinned: true,
            };
            cfg.agents
                .profiles
                .insert("default".to_string(), agent_ref.clone());
            if cfg.agents.active_agent.trim().is_empty() {
                cfg.agents.active_agent = "default".to_string();
            }
            cfg.agents.agent_order = group_agent_order(cfg, &normalized_agent_order(cfg));
            Ok(agent_ref)
        })
    }

    /// Ensure the built-in QA agent (`QwenPaw_QA_Agent_0.2`) is configured if neither
    /// it nor legacy QA ID is present.
    pub fn ensure_builtin_qa_agent(&self) -> Result<AgentProfileRef> {
        self.config_store.mutate_config(|cfg| {
            if let Some(existing) = cfg.agents.profiles.get(BUILTIN_QA_AGENT_ID) {
                return Ok(existing.clone());
            }
            if let Some(legacy) = cfg.agents.profiles.get(LEGACY_QA_AGENT_ID) {
                return Ok(legacy.clone());
            }
            let qa_ws = self
                .root_working_dir
                .join("workspaces")
                .join(BUILTIN_QA_AGENT_ID);
            let lang = normalize_agent_language(&cfg.agents.language);
            initialize_workspace_skeleton(&qa_ws, lang, Some("qa"))?;
            let mut profile_cfg = AgentProfileConfig::new(
                BUILTIN_QA_AGENT_ID,
                BUILTIN_QA_AGENT_NAME,
                qa_ws.to_string_lossy(),
            );
            profile_cfg.description = QA_TEMPLATE_DESCRIPTION.to_string();
            profile_cfg.language = lang.to_string();
            profile_cfg.template_id = Some("qa".to_string());
            self.config_store.save_agent_config(&qa_ws, &profile_cfg)?;
            let agent_ref = AgentProfileRef {
                id: BUILTIN_QA_AGENT_ID.to_string(),
                workspace_dir: qa_ws.to_string_lossy().into_owned(),
                enabled: true,
                pinned: false,
            };
            cfg.agents
                .profiles
                .insert(BUILTIN_QA_AGENT_ID.to_string(), agent_ref.clone());
            cfg.agents.agent_order = group_agent_order(cfg, &normalized_agent_order(cfg));
            Ok(agent_ref)
        })
    }

    pub async fn get_loaded_agent(&self, agent_id: &str) -> Option<Arc<Workspace>> {
        self.workspaces.read().await.get(agent_id).cloned()
    }

    pub async fn loaded_count(&self) -> usize {
        self.workspaces.read().await.len()
    }

    pub fn get_agent_startup_status(&self, agent_id: &str, enabled: bool) -> AgentStartupStatus {
        if !enabled {
            return AgentStartupStatus::Disabled;
        }
        self.startup_statuses
            .read()
            .ok()
            .and_then(|g| g.get(agent_id).copied())
            .unwrap_or(AgentStartupStatus::Pending)
    }

    fn set_startup_status(&self, agent_id: &str, status: AgentStartupStatus) {
        if let Ok(mut g) = self.startup_statuses.write() {
            g.insert(agent_id.to_string(), status);
        }
    }

    /// Lazily initialize, start, and return the [`Workspace`] for `agent_id`.
    pub async fn get_agent(&self, agent_id: &str) -> Result<Arc<Workspace>> {
        if let Some(existing) = self.workspaces.read().await.get(agent_id).cloned() {
            return Ok(existing);
        }

        let cfg = self.config_store.load_config()?;
        let Some(agent_ref) = cfg.agents.profiles.get(agent_id) else {
            return Err(QwenPawError::UnknownAgent(format!(
                "Agent '{agent_id}' not found"
            )));
        };
        if !agent_ref.enabled {
            return Err(QwenPawError::AgentState(format!(
                "Agent '{agent_id}' is disabled"
            )));
        }

        self.set_startup_status(agent_id, AgentStartupStatus::Starting);
        let ws_dir = PathBuf::from(&agent_ref.workspace_dir);
        let ws = match Workspace::load_or_init(
            agent_id,
            &ws_dir,
            &self.root_working_dir,
            &self.secret_dir,
        )
        .await
        {
            Ok(ws) => ws,
            Err(err) => {
                self.set_startup_status(agent_id, AgentStartupStatus::Failed);
                return Err(err);
            }
        };

        if let Some(model) = self
            .default_override_model
            .read()
            .ok()
            .and_then(|g| g.clone())
        {
            ws.set_model(model);
        }
        if let Some(bridge_arc) = self.self_weak.read().ok().and_then(|w| w.upgrade()) {
            ws.attach_agent_tool_bridge(bridge_arc);
        }

        if let Err(err) = ws.start().await {
            self.set_startup_status(agent_id, AgentStartupStatus::Failed);
            return Err(err);
        }

        let mut map = self.workspaces.write().await;
        if let Some(raced) = map.get(agent_id).cloned() {
            let _ = ws.stop().await;
            return Ok(raced);
        }
        map.insert(agent_id.to_string(), Arc::clone(&ws));
        self.set_startup_status(agent_id, AgentStartupStatus::Running);
        Ok(ws)
    }

    /// Stop the current [`Workspace`] (if loaded) and rebuild a fresh instance from config.
    pub async fn reload_agent(&self, agent_id: &str) -> Result<Arc<Workspace>> {
        let old = self.workspaces.write().await.remove(agent_id);
        if let Some(ws) = old {
            let _ = ws.stop().await;
        }
        self.set_startup_status(agent_id, AgentStartupStatus::Pending);
        self.get_agent(agent_id).await
    }

    /// Stop all currently loaded workspaces cleanly.
    pub async fn stop_all(&self) -> Result<()> {
        let entries: Vec<(String, Arc<Workspace>)> = {
            let mut map = self.workspaces.write().await;
            map.drain().collect()
        };
        for (id, ws) in entries {
            let _ = ws.stop().await;
            self.set_startup_status(&id, AgentStartupStatus::Pending);
        }
        Ok(())
    }

    // ----- Agent Listing, Backends & Status -----

    /// Return backend catalog (`GET /api/agents/backends`, `33-agents-backends`).
    pub fn list_backends(&self) -> BackendCatalogResponse {
        BackendCatalogResponse {
            backends: vec![BackendCatalogEntry {
                id: "qwenpaw".to_string(),
                label: "QwenPaw".to_string(),
                plugin_id: None,
                status: "available".to_string(),
                capabilities: BTreeMap::new(),
                config_fields: Vec::new(),
            }],
        }
    }

    /// Return all configured agents (`GET /api/agents`, `32-agents-list`).
    pub fn list_agents_summary(&self) -> Result<AgentListResponse> {
        let cfg = self.config_store.load_config()?;
        let ordered = group_agent_order(&cfg, &normalized_agent_order(&cfg));
        let mut agents = Vec::with_capacity(ordered.len());

        for agent_id in ordered {
            let Some(agent_ref) = cfg.agents.profiles.get(&agent_id) else {
                continue;
            };
            let enabled = agent_ref.enabled;
            let pinned = agent_id == "default" || agent_ref.pinned;
            let startup_status = self.get_agent_startup_status(&agent_id, enabled);
            let ws_path = PathBuf::from(&agent_ref.workspace_dir);

            match self.config_store.load_agent_config(&agent_id, &ws_path) {
                Ok(agent_cfg) => {
                    let mut description = agent_cfg.description.clone();
                    let profile_desc = read_profile_description(&ws_path);
                    if !profile_desc.is_empty() {
                        if description.trim().is_empty() {
                            description = profile_desc;
                        } else {
                            description = format!("{} | {}", description.trim(), profile_desc);
                        }
                    }

                    let managed_by_app = agent_cfg
                        .template_id
                        .as_deref()
                        .and_then(|t| t.strip_prefix("pawapp:"))
                        .map(str::to_string);
                    let mut backend_capabilities = BTreeMap::new();
                    if agent_cfg.backend == "qwenpaw" {
                        backend_capabilities.insert("workspace_ui".to_string(), json!(true));
                    }
                    let backend_model = agent_cfg
                        .backend_settings
                        .get("model")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let backend_reasoning_effort = agent_cfg
                        .backend_settings
                        .get("reasoning_effort")
                        .and_then(Value::as_str)
                        .map(str::to_string);

                    agents.push(AgentSummary {
                        id: agent_id,
                        name: agent_cfg.name,
                        description,
                        workspace_dir: agent_ref.workspace_dir.clone(),
                        enabled,
                        pinned,
                        startup_status,
                        backend: agent_cfg.backend,
                        backend_capabilities,
                        backend_status: "available".to_string(),
                        backend_plugin_id: None,
                        backend_model,
                        backend_reasoning_effort,
                        active_model: agent_cfg.active_model,
                        managed_by_app: managed_by_app.clone(),
                        available_in_chat: managed_by_app.is_none(),
                    });
                }
                Err(_) => {
                    agents.push(AgentSummary {
                        id: agent_id.clone(),
                        name: agent_id,
                        description: String::new(),
                        workspace_dir: agent_ref.workspace_dir.clone(),
                        enabled,
                        pinned,
                        startup_status,
                        backend: "qwenpaw".to_string(),
                        backend_capabilities: BTreeMap::from([(
                            "workspace_ui".to_string(),
                            json!(true),
                        )]),
                        backend_status: "available".to_string(),
                        backend_plugin_id: None,
                        backend_model: None,
                        backend_reasoning_effort: None,
                        active_model: None,
                        managed_by_app: None,
                        available_in_chat: true,
                    });
                }
            }
        }

        Ok(AgentListResponse { agents })
    }

    pub async fn get_agent_status(&self, agent_id: &str) -> Result<AgentRuntimeStatus> {
        let cfg = self.config_store.load_config()?;
        let Some(agent_ref) = cfg.agents.profiles.get(agent_id) else {
            return Err(QwenPawError::UnknownAgent(format!(
                "Agent '{agent_id}' not found"
            )));
        };
        if !agent_ref.enabled {
            return Ok(AgentRuntimeStatus::disabled());
        }
        if let Some(ws) = self.get_loaded_agent(agent_id).await {
            return Ok(ws.task_tracker.get_global_status().await);
        }
        Ok(AgentRuntimeStatus::default())
    }

    // ----- Agent CRUD, Ordering, Pinning, Toggle -----

    pub fn create_agent(&self, req: CreateAgentInput) -> Result<AgentProfileRef> {
        let cfg = self.config_store.load_config()?;
        let existing_ids: HashSet<String> = cfg.agents.profiles.keys().cloned().collect();

        let new_id = if let Some(ref raw_id) = req.id {
            let sanitized = sanitize_agent_id(raw_id);
            validate_agent_id(&sanitized, &existing_ids)?;
            sanitized
        } else {
            let mut chosen = None;
            for _ in 0..10 {
                let cand = generate_short_agent_id();
                if !existing_ids.contains(&cand) {
                    chosen = Some(cand);
                    break;
                }
            }
            chosen.ok_or_else(|| {
                QwenPawError::AgentState("Failed to generate unique agent ID".into())
            })?
        };

        let workspace_dir = if let Some(ref raw_ws) = req.workspace_dir {
            let trimmed = raw_ws.trim();
            if trimmed.is_empty() {
                return Err(QwenPawError::Validation(
                    "workspace_dir must not be empty".into(),
                ));
            }
            let p = PathBuf::from(trimmed);
            if p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(QwenPawError::Validation(
                    "workspace_dir must not contain '..' segments".into(),
                ));
            }
            if p.is_absolute() {
                p
            } else {
                self.root_working_dir.join(p)
            }
        } else {
            self.root_working_dir.join("workspaces").join(&new_id)
        };

        let lang =
            normalize_agent_language(req.language.as_deref().unwrap_or(&cfg.agents.language));
        initialize_workspace_skeleton(&workspace_dir, lang, None)?;

        let mut profile =
            AgentProfileConfig::new(&new_id, &req.name, workspace_dir.to_string_lossy());
        profile.description = req.description;
        profile.backend = if req.backend.trim().is_empty() {
            "qwenpaw".to_string()
        } else {
            req.backend
        };
        profile.backend_settings = req.backend_settings;
        profile.language = lang.to_string();
        if profile.backend == "qwenpaw" {
            profile.active_model = req.active_model;
        }
        profile.subagent_model = req.subagent_model;
        profile.thinking_level = req.thinking_level;
        profile.thinking_budget = req.thinking_budget;

        let agent_ref = AgentProfileRef {
            id: new_id.clone(),
            workspace_dir: workspace_dir.to_string_lossy().into_owned(),
            enabled: true,
            pinned: false,
        };

        self.config_store.mutate_config(|c| {
            if c.agents.profiles.contains_key(&new_id) {
                return Err(QwenPawError::Validation(format!(
                    "Agent ID '{new_id}' already exists"
                )));
            }
            self.config_store
                .save_agent_config(&workspace_dir, &profile)?;
            c.agents.profiles.insert(new_id.clone(), agent_ref.clone());
            c.agents.agent_order = group_agent_order(c, &normalized_agent_order(c));
            Ok(())
        })?;

        Ok(agent_ref)
    }

    pub fn update_agent(
        &self,
        agent_id: &str,
        mut updated: AgentProfileConfig,
    ) -> Result<AgentProfileConfig> {
        let cfg = self.config_store.load_config()?;
        let Some(agent_ref) = cfg.agents.profiles.get(agent_id) else {
            return Err(QwenPawError::UnknownAgent(format!(
                "Agent '{agent_id}' not found"
            )));
        };
        let ws_dir = PathBuf::from(&agent_ref.workspace_dir);
        updated.id = agent_id.to_string();
        updated.workspace_dir = agent_ref.workspace_dir.clone();
        self.config_store.save_agent_config(&ws_dir, &updated)?;
        Ok(updated)
    }

    pub fn copy_agent(
        &self,
        source_id: &str,
        name: Option<String>,
        copy_md_files: bool,
        copy_skills: bool,
        copy_jobs: bool,
    ) -> Result<AgentProfileRef> {
        let cfg = self.config_store.load_config()?;
        let Some(src_ref) = cfg.agents.profiles.get(source_id) else {
            return Err(QwenPawError::UnknownAgent(format!(
                "Agent '{source_id}' not found"
            )));
        };
        let src_ws = PathBuf::from(&src_ref.workspace_dir);
        let src_cfg = self.config_store.load_agent_config(source_id, &src_ws)?;

        let existing_ids: HashSet<String> = cfg.agents.profiles.keys().cloned().collect();
        let new_id = (0..10)
            .map(|_| generate_short_agent_id())
            .find(|id| !existing_ids.contains(id))
            .ok_or_else(|| QwenPawError::AgentState("Failed to generate unique agent ID".into()))?;
        let new_name = name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{} Copy", src_cfg.name));

        let dst_ws = self.root_working_dir.join("workspaces").join(&new_id);
        let lang = normalize_agent_language(&src_cfg.language);
        initialize_workspace_skeleton(&dst_ws, lang, None)?;

        if copy_md_files && src_ws.is_dir() {
            for md_name in [
                "AGENTS.md",
                "SOUL.md",
                "PROFILE.md",
                "HEARTBEAT.md",
                "BOOTSTRAP.md",
            ] {
                let s = src_ws.join(md_name);
                if s.is_file() {
                    let _ = fs::copy(&s, dst_ws.join(md_name));
                }
            }
        }
        if copy_skills && src_ws.join("skills").is_dir() {
            let _ = copy_dir_recursive(&src_ws.join("skills"), &dst_ws.join("skills"));
            let manifest = src_ws.join("skill.json");
            if manifest.is_file() {
                let _ = fs::copy(&manifest, dst_ws.join("skill.json"));
            }
        }
        if copy_jobs && src_ws.join("jobs.json").is_file() {
            let _ = fs::copy(src_ws.join("jobs.json"), dst_ws.join("jobs.json"));
        }

        let mut dst_cfg = src_cfg;
        dst_cfg.id = new_id.clone();
        dst_cfg.name = new_name;
        dst_cfg.workspace_dir = dst_ws.to_string_lossy().into_owned();
        dst_cfg.channels = None;
        if dst_cfg.backend != "qwenpaw" {
            dst_cfg.mail = None;
        }

        let agent_ref = AgentProfileRef {
            id: new_id.clone(),
            workspace_dir: dst_cfg.workspace_dir.clone(),
            enabled: true,
            pinned: false,
        };
        self.config_store.mutate_config(|c| {
            self.config_store.save_agent_config(&dst_ws, &dst_cfg)?;
            c.agents.profiles.insert(new_id.clone(), agent_ref.clone());
            c.agents.agent_order = group_agent_order(c, &normalized_agent_order(c));
            Ok(())
        })?;
        Ok(agent_ref)
    }

    pub async fn delete_agent(&self, agent_id: &str, remove_files: bool) -> Result<bool> {
        if agent_id == "default" {
            return Err(QwenPawError::Validation(
                "Cannot delete the default agent".into(),
            ));
        }
        if let Some(ws) = self.workspaces.write().await.remove(agent_id) {
            let _ = ws.stop().await;
        }
        let ws_dir_opt = self.config_store.mutate_config(|cfg| {
            let Some(removed) = cfg.agents.profiles.remove(agent_id) else {
                return Err(QwenPawError::UnknownAgent(format!(
                    "Agent '{agent_id}' not found"
                )));
            };
            cfg.agents.agent_order.retain(|id| id != agent_id);
            Ok(PathBuf::from(removed.workspace_dir))
        })?;

        if remove_files && ws_dir_opt.is_dir() {
            let _ = fs::remove_dir_all(&ws_dir_opt);
        }
        if let Ok(mut g) = self.startup_statuses.write() {
            g.remove(agent_id);
        }
        Ok(true)
    }

    pub fn reorder_agents(&self, agent_ids: Vec<String>) -> Result<Vec<String>> {
        self.config_store.mutate_config(|cfg| {
            let configured: HashSet<&String> = cfg.agents.profiles.keys().collect();
            let unique: HashSet<&String> = agent_ids.iter().collect();
            if agent_ids.len() != unique.len() || unique != configured {
                return Err(QwenPawError::Validation(
                    "Each configured agent ID must appear exactly once.".into(),
                ));
            }
            if group_agent_order(cfg, &agent_ids) != agent_ids {
                return Err(QwenPawError::Validation(
                    "Agent order must keep default first and pinned agents before unpinned agents."
                        .into(),
                ));
            }
            cfg.agents.agent_order = agent_ids.clone();
            Ok(agent_ids)
        })
    }

    pub fn pin_agent(&self, agent_id: &str, pinned: bool) -> Result<bool> {
        if agent_id == "default" && !pinned {
            return Err(QwenPawError::Validation(
                "Cannot unpin the default agent".into(),
            ));
        }
        self.config_store.mutate_config(|cfg| {
            let Some(profile) = cfg.agents.profiles.get_mut(agent_id) else {
                return Err(QwenPawError::UnknownAgent(format!(
                    "Agent '{agent_id}' not found"
                )));
            };
            if agent_id != "default" {
                profile.pinned = pinned;
                cfg.agents.agent_order = group_agent_order(cfg, &normalized_agent_order(cfg));
            }
            Ok(true)
        })
    }

    pub async fn toggle_agent(&self, agent_id: &str, enabled: bool) -> Result<bool> {
        if agent_id == "default" && !enabled {
            return Err(QwenPawError::Validation(
                "Cannot disable the default agent".into(),
            ));
        }
        self.config_store.mutate_config(|cfg| {
            let Some(profile) = cfg.agents.profiles.get_mut(agent_id) else {
                return Err(QwenPawError::UnknownAgent(format!(
                    "Agent '{agent_id}' not found"
                )));
            };
            profile.enabled = enabled;
            Ok(())
        })?;
        if !enabled {
            if let Some(ws) = self.workspaces.write().await.remove(agent_id) {
                let _ = ws.stop().await;
            }
            self.set_startup_status(agent_id, AgentStartupStatus::Disabled);
        } else {
            self.set_startup_status(agent_id, AgentStartupStatus::Pending);
        }
        Ok(enabled)
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if src_path.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AgentToolBridge Implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl AgentToolBridge for MultiAgentManager {
    async fn list_agents(&self) -> Result<Value> {
        let resp = self.list_agents_summary()?;
        serde_json::to_value(resp).map_err(QwenPawError::from)
    }

    async fn chat_with_agent(
        &self,
        to_agent: &str,
        text: &str,
        session_id: Option<&str>,
        timeout_secs: u64,
    ) -> Result<Value> {
        let ws = self.get_agent(to_agent).await?;
        let sid = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("interagent:{to_agent}:{}", Uuid::new_v4().simple()));
        let prompt = if text.trim_start().starts_with("[Agent ") {
            text.to_string()
        } else {
            format!("[Agent coordinator requesting] {text}")
        };
        let mut req = AgentRequest {
            input: vec![Message::user(prompt)],
            session_id: Some(sid.clone()),
            user_id: Some("interagent".to_string()),
            ..AgentRequest::default()
        };
        req.extra.insert("channel".into(), json!("console"));

        let dur = Duration::from_secs(timeout_secs.max(1));
        let events = tokio::time::timeout(dur, ws.run_query(req))
            .await
            .map_err(|_| {
                QwenPawError::ModelTimeout(format!(
                    "chat_with_agent('{to_agent}') timed out after {timeout_secs}s"
                ))
            })??;
        let reply = extract_assistant_text_from_events(&events);
        Ok(json!({
            "agent_id": to_agent,
            "session_id": sid,
            "status": "completed",
            "reply": reply,
        }))
    }

    async fn submit_to_agent(
        &self,
        to_agent: &str,
        text: &str,
        session_id: Option<&str>,
        timeout_secs: Option<f64>,
    ) -> Result<Value> {
        let ws = self.get_agent(to_agent).await?;
        let sid = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("interagent:{to_agent}:{}", Uuid::new_v4().simple()));
        let prompt = text.to_string();
        let target = to_agent.to_string();
        let target_in_task = target.clone();
        let sid_clone = sid.clone();
        let timeout = Duration::from_secs_f64(timeout_secs.unwrap_or(600.0).max(1.0));

        let task_id = self.task_tracker.submit_task(
            "caller",
            &target,
            &sid,
            move |_tok: CancellationToken| async move {
                let mut req = AgentRequest {
                    input: vec![Message::user(prompt)],
                    session_id: Some(sid_clone.clone()),
                    user_id: Some("interagent".to_string()),
                    ..AgentRequest::default()
                };
                req.extra.insert("channel".into(), json!("console"));
                let events = tokio::time::timeout(timeout, ws.run_query(req))
                    .await
                    .map_err(|_| {
                        QwenPawError::ModelTimeout("submitted agent task timed out".into())
                    })??;
                Ok(json!({
                    "agent_id": target_in_task,
                    "session_id": sid_clone,
                    "reply": extract_assistant_text_from_events(&events),
                }))
            },
        );

        Ok(json!({
            "task_id": task_id,
            "status": "running",
            "agent_id": to_agent,
            "session_id": sid,
        }))
    }

    async fn check_agent_task(&self, task_id: &str) -> Result<Value> {
        let view = self
            .task_tracker
            .get_task(task_id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Agent task '{task_id}' not found")))?;
        serde_json::to_value(view).map_err(QwenPawError::from)
    }

    async fn spawn_subagent(&self, params: Value) -> Result<Value> {
        let prompt = params
            .get("prompt")
            .or_else(|| params.get("task"))
            .or_else(|| params.get("instruction"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| QwenPawError::Validation("spawn_subagent requires 'prompt'".into()))?
            .to_string();

        let agent_id = params
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        let ws = self.get_agent(&agent_id).await?;

        let session_id = params
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("subagent:{agent_id}:{}", Uuid::new_v4().simple()));

        let allowed_tools: Option<HashSet<String>> = params
            .get("allowed_tools")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            });

        let background = params
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let timeout_secs = params
            .get("timeout_seconds")
            .and_then(Value::as_f64)
            .unwrap_or(600.0)
            .max(1.0);

        let mut rt_owned = (*ws.build_runtime()).clone_for_subagent(allowed_tools);
        if let Some(model_str) = params.get("model").and_then(Value::as_str) {
            if let Some((pid, mid)) = model_str.split_once(':') {
                rt_owned.config.active_model = Some(ModelSlotConfig {
                    provider_id: pid.to_string(),
                    model: mid.to_string(),
                });
            }
        }
        let runtime = Arc::new(rt_owned);

        let mut req = AgentRequest {
            input: vec![Message::user(prompt)],
            session_id: Some(session_id.clone()),
            user_id: Some("subagent".to_string()),
            ..AgentRequest::default()
        };
        req.extra.insert("_spawn_subagent".into(), json!(true));
        req.extra.insert("channel".into(), json!("console"));

        if background {
            let sid_clone = session_id.clone();
            let aid_clone = agent_id.clone();
            let task_id = self.task_tracker.submit_task(
                &agent_id,
                &agent_id,
                &session_id,
                move |tok| async move {
                    let resp = tokio::time::timeout(
                        Duration::from_secs_f64(timeout_secs),
                        runtime.run(req, tok),
                    )
                    .await
                    .map_err(|_| QwenPawError::ModelTimeout("subagent timed out".into()))??;
                    let text = resp
                        .output
                        .last()
                        .map(Message::text_content)
                        .unwrap_or_default();
                    Ok(json!({
                        "agent_id": aid_clone,
                        "session_id": sid_clone,
                        "reply": text,
                    }))
                },
            );
            return Ok(json!({
                "task_id": task_id,
                "status": "running",
                "agent_id": agent_id,
                "session_id": session_id,
            }));
        }

        let resp = tokio::time::timeout(
            Duration::from_secs_f64(timeout_secs),
            runtime.run(req, CancellationToken::new()),
        )
        .await
        .map_err(|_| QwenPawError::ModelTimeout("subagent timed out".into()))??;
        let reply = resp
            .output
            .last()
            .map(Message::text_content)
            .unwrap_or_default();
        Ok(json!({
            "status": "completed",
            "agent_id": agent_id,
            "session_id": session_id,
            "reply": reply,
        }))
    }

    async fn delegate_external_agent(&self, params: Value) -> Result<Value> {
        let agent = params
            .get("agent")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                QwenPawError::Validation("delegate_external_agent requires 'agent'".into())
            })?
            .to_string();
        let prompt = params
            .get("prompt")
            .or_else(|| params.get("task"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                QwenPawError::Validation("delegate_external_agent requires 'prompt'".into())
            })?
            .to_string();
        let chat_id = params
            .get("chat_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("ext:{}", Uuid::new_v4().simple()));
        let cwd = params
            .get("cwd")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| self.root_working_dir.clone());

        let outcome = self
            .acp_service
            .run_turn(AcpRunTurnRequest {
                chat_id: chat_id.clone(),
                agent: agent.clone(),
                cwd,
                prompt_blocks: vec![AcpContentBlock::text(prompt)],
                restart: false,
                require_existing: false,
                on_message: None,
            })
            .await?;

        match outcome {
            AcpTurnOutcome::Completed { event } => {
                let reply = event
                    .as_ref()
                    .and_then(|e| e.get("output"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.last())
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_array)
                    .map(|blocks| {
                        blocks
                            .iter()
                            .filter_map(|b| b.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                Ok(json!({
                    "status": "completed",
                    "agent": agent,
                    "chat_id": chat_id,
                    "event": event,
                    "reply": reply,
                }))
            }
            AcpTurnOutcome::PermissionRequired {
                suspended_permission,
                event,
            } => Ok(json!({
                "status": "permission_required",
                "agent": agent,
                "chat_id": chat_id,
                "permission": suspended_permission,
                "event": event,
            })),
        }
    }
}

trait AgentRuntimeSubagentExt {
    fn clone_for_subagent(&self, allowlist: Option<HashSet<String>>) -> AgentRuntime;
}

impl AgentRuntimeSubagentExt for AgentRuntime {
    fn clone_for_subagent(&self, allowlist: Option<HashSet<String>>) -> AgentRuntime {
        let mut rt = AgentRuntime::new(self.config.clone(), Arc::clone(&self.toolkit))
            .with_stop_handler(Arc::clone(&self.stop_handler))
            .with_guard(Arc::clone(&self.guard))
            .with_persistence(
                self.transcripts.clone(),
                self.event_store.clone(),
                self.token_usage.clone(),
                self.agent_stats.clone(),
            )
            .with_langfuse(self.langfuse.clone())
            .with_modes(self.modes.clone());
        rt.prompt_builder = self.prompt_builder.clone();
        if let Some(ref pm) = self.provider_manager {
            rt = rt.with_provider_manager(Arc::clone(pm));
        }
        if let Some(ref mdl) = self.model {
            rt = rt.with_model(Arc::clone(mdl));
        }
        if let Some(ref cm) = self.context_manager {
            rt = rt.with_context_manager(Arc::clone(cm));
        }
        if let Some(ref gov) = self.governor {
            rt = rt.with_governor(Arc::clone(gov));
        }
        if let Some(ref tc) = self.tool_calls {
            rt = rt.with_tool_calls(Arc::clone(tc));
        }
        if let Some(ref mem) = self.memory_store {
            rt = rt.with_memory_store(Arc::clone(mem));
        }
        if let Some(allow) = allowlist {
            let filtered_tk = Toolkit::new();
            for def in self.toolkit.definitions(true, Some(&allow)) {
                if let Some(tool) = self.toolkit.get(&def.name) {
                    filtered_tk.register(tool);
                }
            }
            rt.toolkit = Arc::new(filtered_tk);
        }
        rt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use qwenpaw_providers::{ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent};
    use tempfile::tempdir;

    struct SubagentMockModel;

    #[async_trait]
    impl ChatModel for SubagentMockModel {
        fn model_id(&self) -> &str {
            "mock-sub"
        }

        fn provider_id(&self) -> &str {
            "mock"
        }

        fn context_window(&self) -> u32 {
            16_384
        }

        async fn complete(&self, _request: ChatRequest) -> Result<ChatResponse> {
            Ok(ChatResponse {
                content: "subagent ok".to_string(),
                ..ChatResponse::default()
            })
        }

        async fn stream(&self, _request: ChatRequest) -> Result<ChatStream> {
            let events: Vec<Result<StreamEvent>> = vec![
                Ok(StreamEvent::TextDelta("Worker answered.".to_string())),
                Ok(StreamEvent::Done {
                    finish_reason: FinishReason::Stop,
                }),
            ];
            Ok(Box::pin(futures_util::stream::iter(events)))
        }
    }

    #[tokio::test]
    async fn multi_agent_manager_crud_profile_summary_and_ordering() {
        let tmp = tempdir().unwrap();
        let mgr = MultiAgentManager::open_in_dirs(tmp.path(), tmp.path().join("secret"));
        let def_ref = mgr.ensure_default_agent().unwrap();
        assert_eq!(def_ref.id, "default");
        assert!(def_ref.pinned);
        let def_ws = PathBuf::from(&def_ref.workspace_dir);
        assert!(def_ws.join("sessions").is_dir());
        assert!(def_ws.join("memory").is_dir());
        assert!(def_ws.join("skills").is_dir());
        assert!(def_ws.join("jobs.json").is_file());
        assert!(def_ws.join("chats.json").is_file());
        assert!(!def_ws.join("AGENTS.md").exists());
        assert!(!def_ws.join("PROFILE.md").exists());
        assert!(!def_ws.join("SOUL.md").exists());
        assert!(!def_ws.join("HEARTBEAT.md").exists());
        let initial_list = mgr.list_agents_summary().unwrap();
        assert_eq!(initial_list.agents.len(), 1);
        assert_eq!(
            initial_list.agents[0].description,
            "Default QwenPaw agent (migrated from legacy config)"
        );

        fs::write(
            def_ws.join("PROFILE.md"),
            "## Identity\n- Name: Paw\n- Role: Core Helper\n\n## User Profile\nIgnore me\n",
        )
        .unwrap();

        let a1 = mgr
            .create_agent(CreateAgentInput {
                id: Some("alpha_agent".into()),
                name: "Alpha".into(),
                description: "First custom".into(),
                ..CreateAgentInput::default()
            })
            .unwrap();
        assert_eq!(a1.id, "alpha_agent");
        assert!(PathBuf::from(&a1.workspace_dir).join("AGENTS.md").is_file());
        assert!(PathBuf::from(&a1.workspace_dir)
            .join("PROFILE.md")
            .is_file());
        assert!(PathBuf::from(&a1.workspace_dir)
            .join("HEARTBEAT.md")
            .is_file());

        let copy = mgr
            .copy_agent("alpha_agent", Some("Alpha Copy".into()), true, false, false)
            .unwrap();
        assert_ne!(copy.id, "alpha_agent");

        // Pin the copy so display order places default, then copy (pinned), then alpha_agent
        mgr.pin_agent(&copy.id, true).unwrap();
        let list = mgr.list_agents_summary().unwrap();
        assert_eq!(list.agents.len(), 3);
        assert_eq!(list.agents[0].id, "default");
        assert!(list.agents[0]
            .description
            .starts_with(DEFAULT_AGENT_MIGRATED_DESCRIPTION));
        assert!(list.agents[0].description.contains("Name: Paw"));
        assert_eq!(
            list.agents[0].backend_capabilities.get("workspace_ui"),
            Some(&json!(true))
        );
        assert_eq!(list.agents[1].id, copy.id);
        assert!(list.agents[1].pinned);
        assert_eq!(list.agents[2].id, "alpha_agent");

        // Reject invalid order (default not first)
        assert!(mgr
            .reorder_agents(vec![
                copy.id.clone(),
                "default".into(),
                "alpha_agent".into()
            ])
            .is_err());
        assert!(mgr.delete_agent("default", false).await.is_err());

        // Disable then delete custom agent
        assert!(!mgr.toggle_agent(&copy.id, false).await.unwrap());
        assert_eq!(
            mgr.get_agent_status(&copy.id).await.unwrap().status,
            "disabled"
        );
        assert!(mgr.delete_agent(&copy.id, true).await.unwrap());
        assert_eq!(mgr.list_agents_summary().unwrap().agents.len(), 2);
    }

    #[tokio::test]
    async fn multi_agent_manager_lazy_loads_and_bridges_inter_agent_chat_and_subagent() {
        let tmp = tempdir().unwrap();
        let mgr = MultiAgentManager::open_in_dirs(tmp.path(), tmp.path().join("secret"));
        mgr.ensure_default_agent().unwrap();
        mgr.create_agent(CreateAgentInput {
            id: Some("worker1".into()),
            name: "Worker One".into(),
            ..CreateAgentInput::default()
        })
        .unwrap();
        mgr.set_override_model(Arc::new(SubagentMockModel)).await;

        assert_eq!(mgr.loaded_count().await, 0);
        let chat_res = mgr
            .chat_with_agent("worker1", "Check files", None, 10)
            .await
            .unwrap();
        assert_eq!(chat_res["reply"], "Worker answered.");
        assert_eq!(mgr.loaded_count().await, 1);

        let bg = mgr
            .submit_to_agent("worker1", "Run async", None, Some(10.0))
            .await
            .unwrap();
        let tid = bg["task_id"].as_str().unwrap().to_string();
        let mut check = mgr.check_agent_task(&tid).await.unwrap();
        for _ in 0..200 {
            if check["status"] != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            check = mgr.check_agent_task(&tid).await.unwrap();
        }
        assert_eq!(check["status"], "completed");
        assert_eq!(check["result"]["reply"], "Worker answered.");

        let sub = mgr
            .spawn_subagent(json!({
                "prompt": "Summarize",
                "agent_id": "default",
                "allowed_tools": ["get_current_time"]
            }))
            .await
            .unwrap();
        assert_eq!(sub["status"], "completed");
        assert_eq!(sub["reply"], "Worker answered.");

        mgr.stop_all().await.unwrap();
        assert_eq!(mgr.loaded_count().await, 0);
    }
}
