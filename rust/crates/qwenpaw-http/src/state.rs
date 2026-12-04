//! Shared HTTP application state (`AppState`), supporting runtime registries
//! (`LoginRateLimiter`, `RelayRuns`, `AvatarStore`, OAuth sessions), initialization
//! (`from_working_dir`, `from_dirs`, `from_env`), and `resolve_agent_workspace`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use qwenpaw_agent::{
    ImportJobManager, MultiAgentManager, ProviderImportService, ScannerSkillHook,
    SecuritySecretResolver, SecurityValueCipher, Workspace,
};
use qwenpaw_browser::{
    BrowserKernelManager, BrowserRuntimeConfig, BrowserService, ChromeBridgeHub,
};
use qwenpaw_channels::{ChannelAccessControl, ChannelManager, ChannelQrSessionStore};
use qwenpaw_config::ConfigStore;
use qwenpaw_hub::{HubControlService, PlatformRuntimeConnection};
use qwenpaw_providers::ProviderManager;
use qwenpaw_sandbox::TerminalManager;
use qwenpaw_scheduler::MailAccessControl;
use qwenpaw_security::{ApprovalService, AuthService, ScanMode, SecretStore};
use qwenpaw_skills_mcp::{MarketService, PluginRegistry, SkillManager};
use qwenpaw_storage::{
    AgentStatsStore, BackupJobSnapshot, BackupManager, ConsolePushStore, InboxStore,
    InboxTraceStore, NotificationStore, TokenUsageManager,
};
use qwenpaw_tools::ToolCallTracker;
use qwenpaw_types::constants::{
    resolve_backup_dir, resolve_secret_dir, resolve_working_dir, EnvVarLoader,
};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::EnvStore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::static_spa::resolve_console_static_dir;

fn unix_now_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// LoginRateLimiter (`app/rate_limiter.py`)
// ---------------------------------------------------------------------------

/// In-memory brute-force protection for `/api/auth/login`.
#[derive(Debug)]
pub struct LoginRateLimiter {
    ip_attempts: HashMap<String, VecDeque<(f64, bool, String)>>,
    locked_ips: HashMap<String, f64>,
    user_attempts: HashMap<String, VecDeque<(f64, bool)>>,
    locked_users: HashMap<String, f64>,
    pub user_max_failed_attempts: usize,
    pub user_lock_duration_secs: f64,
    pub ip_max_failed_per_minute: usize,
    pub ip_max_total_per_minute: usize,
    pub ip_max_usernames_per_minute: usize,
    pub ip_lock_duration_secs: f64,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self {
            ip_attempts: HashMap::new(),
            locked_ips: HashMap::new(),
            user_attempts: HashMap::new(),
            locked_users: HashMap::new(),
            user_max_failed_attempts: 5,
            user_lock_duration_secs: 15.0 * 60.0,
            ip_max_failed_per_minute: 50,
            ip_max_total_per_minute: 200,
            ip_max_usernames_per_minute: 30,
            ip_lock_duration_secs: 15.0 * 60.0,
        }
    }

    fn cleanup_ip_attempts(deque: &mut VecDeque<(f64, bool, String)>, now: f64) {
        let cutoff = now - 60.0;
        while deque.front().is_some_and(|(ts, _, _)| *ts < cutoff) {
            deque.pop_front();
        }
    }

    fn cleanup_user_attempts(deque: &mut VecDeque<(f64, bool)>, now: f64) {
        let cutoff = now - 60.0;
        while deque.front().is_some_and(|(ts, _)| *ts < cutoff) {
            deque.pop_front();
        }
    }

    pub fn is_ip_locked(&mut self, ip: &str) -> bool {
        let now = unix_now_secs_f64();
        if let Some(&until) = self.locked_ips.get(ip) {
            if now < until {
                return true;
            }
            self.locked_ips.remove(ip);
        }
        false
    }

    pub fn is_ip_rate_limited(&mut self, ip: &str) -> bool {
        let now = unix_now_secs_f64();
        let Some(deque) = self.ip_attempts.get_mut(ip) else {
            return false;
        };
        Self::cleanup_ip_attempts(deque, now);
        if deque.is_empty() {
            return false;
        }
        let failed = deque.iter().filter(|(_, ok, _)| !*ok).count();
        if failed >= self.ip_max_failed_per_minute || deque.len() >= self.ip_max_total_per_minute {
            return true;
        }
        let unique_users: HashSet<&str> = deque.iter().map(|(_, _, u)| u.as_str()).collect();
        unique_users.len() >= self.ip_max_usernames_per_minute
    }

    pub fn is_ip_limited(&mut self, ip: &str) -> bool {
        self.is_ip_locked(ip) || self.is_ip_rate_limited(ip)
    }

    pub fn is_user_locked(&mut self, username: &str) -> bool {
        let now = unix_now_secs_f64();
        if let Some(&until) = self.locked_users.get(username) {
            if now < until {
                return true;
            }
            self.locked_users.remove(username);
        }
        false
    }

    pub fn record_login_attempt(&mut self, ip: &str, username: &str, success: bool) {
        let now = unix_now_secs_f64();
        {
            let ip_q = self.ip_attempts.entry(ip.to_string()).or_default();
            if ip_q.len() >= 300 {
                ip_q.pop_front();
            }
            ip_q.push_back((now, success, username.to_string()));
        }
        {
            let u_q = self.user_attempts.entry(username.to_string()).or_default();
            if u_q.len() >= 100 {
                u_q.pop_front();
            }
            u_q.push_back((now, success));
            Self::cleanup_user_attempts(u_q, now);
            if success {
                u_q.retain(|(_, ok)| *ok);
                self.locked_users.remove(username);
            } else {
                let failed = u_q.iter().filter(|(_, ok)| !*ok).count();
                if failed >= self.user_max_failed_attempts {
                    self.locked_users
                        .insert(username.to_string(), now + self.user_lock_duration_secs);
                }
            }
        }
        if !success && self.is_ip_rate_limited(ip) {
            self.locked_ips
                .insert(ip.to_string(), now + self.ip_lock_duration_secs);
        }
    }

    pub fn clear_user_failed_attempts(&mut self, username: &str) {
        let now = unix_now_secs_f64();
        if let Some(u_q) = self.user_attempts.get_mut(username) {
            Self::cleanup_user_attempts(u_q, now);
            u_q.retain(|(_, ok)| *ok);
        }
        self.locked_users.remove(username);
    }
}

// ---------------------------------------------------------------------------
// RelayRuns (`remote_access/run_state.py`)
// ---------------------------------------------------------------------------

/// Tracks active and finished run IDs across Relay reconnects.
#[derive(Debug, Default)]
pub struct RelayRuns {
    running: HashSet<String>,
    finished: HashSet<String>,
}

impl RelayRuns {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn select_node(&mut self, node_id: &str) {
        let prefix = format!("{node_id}.");
        self.running.retain(|k| k.starts_with(&prefix));
        self.finished.retain(|k| k.starts_with(&prefix));
    }

    pub fn mark_running(&mut self, run_id: impl Into<String>) {
        let id = run_id.into();
        self.finished.remove(&id);
        self.running.insert(id);
    }

    pub fn mark_finished(&mut self, run_id: impl Into<String>) {
        let id = run_id.into();
        self.running.remove(&id);
        self.finished.insert(id);
    }

    pub fn acknowledge(&mut self, finished_ids: &[String]) {
        for id in finished_ids {
            self.finished.remove(id);
        }
    }

    pub fn report(&self) -> BTreeMap<String, Vec<String>> {
        let mut runs: Vec<String> = self.running.iter().cloned().collect();
        runs.sort();
        let mut fin: Vec<String> = self.finished.iter().cloned().collect();
        fin.sort();
        fin.truncate(128);
        BTreeMap::from([("runs".to_string(), runs), ("finished".to_string(), fin)])
    }
}

// ---------------------------------------------------------------------------
// AvatarStore (`user_assets/avatars.py`)
// ---------------------------------------------------------------------------

const AVATAR_MAX_BYTES: usize = 2 * 1024 * 1024;
const AVATAR_HISTORY_LIMIT: usize = 12;

/// Entry in an owner's avatar history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarHistoryEntry {
    pub id: String,
    pub mime: String,
    pub created_at: String,
}

/// Profile snapshot returned by `/api/profile/avatars`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarProfile {
    pub selected: Option<String>,
    pub history: Vec<AvatarHistoryEntry>,
}

/// SQLite-backed avatar image store (`avatars.sqlite3`).
#[derive(Debug)]
pub struct AvatarStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl AvatarStore {
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&db_path)
            .map_err(|e| QwenPawError::Storage(format!("Avatar SQLite open error: {e}")))?;
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|e| QwenPawError::Storage(format!("Avatar SQLite busy_timeout error: {e}")))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS avatar_images (
                owner TEXT NOT NULL,
                id TEXT NOT NULL,
                mime TEXT NOT NULL,
                data BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(owner, id)
            );
            CREATE TABLE IF NOT EXISTS avatar_selection (
                owner TEXT PRIMARY KEY,
                image_id TEXT
            );",
        )
        .map_err(|e| QwenPawError::Storage(format!("Avatar SQLite schema error: {e}")))?;
        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn profile(&self, owner: &str) -> Result<AvatarProfile> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("avatar mutex poisoned".into()))?;
        Self::profile_locked(&conn, owner)
    }

    fn profile_locked(conn: &Connection, owner: &str) -> Result<AvatarProfile> {
        let selected: Option<String> = conn
            .query_row(
                "SELECT image_id FROM avatar_selection WHERE owner = ?1",
                params![owner],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(|e| QwenPawError::Storage(format!("Avatar query error: {e}")))?
            .flatten();

        let mut stmt = conn
            .prepare(
                "SELECT id, mime, created_at FROM avatar_images \
                 WHERE owner = ?1 ORDER BY created_at DESC, id",
            )
            .map_err(|e| QwenPawError::Storage(format!("Avatar prepare error: {e}")))?;
        let rows = stmt
            .query_map(params![owner], |r| {
                Ok(AvatarHistoryEntry {
                    id: r.get(0)?,
                    mime: r.get(1)?,
                    created_at: r.get(2)?,
                })
            })
            .map_err(|e| QwenPawError::Storage(format!("Avatar history error: {e}")))?;
        let mut history = Vec::new();
        for row in rows {
            history.push(row.map_err(|e| QwenPawError::Storage(format!("Avatar row error: {e}")))?);
        }
        Ok(AvatarProfile { selected, history })
    }

    pub fn upload(&self, owner: &str, data: &[u8]) -> Result<AvatarProfile> {
        if data.is_empty() || data.len() > AVATAR_MAX_BYTES {
            return Err(QwenPawError::Validation(format!(
                "Image must be between 1 byte and {AVATAR_MAX_BYTES}"
            )));
        }
        let mime = detect_image_mime(data)
            .ok_or_else(|| QwenPawError::Validation("Unsupported image format".into()))?;
        let mut hasher = Sha256::new();
        hasher.update(data);
        let id = hex::encode(hasher.finalize());
        let created_at = Utc::now().to_rfc3339();

        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("avatar mutex poisoned".into()))?;
        conn.execute(
            "INSERT OR REPLACE INTO avatar_images (owner, id, mime, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![owner, id, mime, data, created_at],
        )
        .map_err(|e| QwenPawError::Storage(format!("Avatar insert error: {e}")))?;
        conn.execute(
            "INSERT OR REPLACE INTO avatar_selection (owner, image_id) VALUES (?1, ?2)",
            params![owner, id],
        )
        .map_err(|e| QwenPawError::Storage(format!("Avatar selection error: {e}")))?;
        conn.execute(
            "DELETE FROM avatar_images WHERE owner = ?1 AND id NOT IN \
             (SELECT id FROM avatar_images WHERE owner = ?1 ORDER BY created_at DESC, id LIMIT ?2)",
            params![owner, AVATAR_HISTORY_LIMIT as i64],
        )
        .map_err(|e| QwenPawError::Storage(format!("Avatar prune error: {e}")))?;
        Self::profile_locked(&conn, owner)
    }

    pub fn select(&self, owner: &str, identifier: Option<&str>) -> Result<AvatarProfile> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("avatar mutex poisoned".into()))?;
        if let Some(id) = identifier {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM avatar_images WHERE owner = ?1 AND id = ?2",
                    params![owner, id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| QwenPawError::Storage(format!("Avatar select lookup error: {e}")))?;
            if exists.is_none() {
                return Err(QwenPawError::NotFound(format!("Avatar '{id}' not found")));
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO avatar_selection (owner, image_id) VALUES (?1, ?2)",
            params![owner, identifier],
        )
        .map_err(|e| QwenPawError::Storage(format!("Avatar select update error: {e}")))?;
        Self::profile_locked(&conn, owner)
    }

    pub fn image(&self, owner: &str, identifier: &str) -> Result<(Vec<u8>, String)> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QwenPawError::Storage("avatar mutex poisoned".into()))?;
        let row: Option<(Vec<u8>, String)> = conn
            .query_row(
                "SELECT data, mime FROM avatar_images WHERE owner = ?1 AND id = ?2",
                params![owner, identifier],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| QwenPawError::Storage(format!("Avatar image lookup error: {e}")))?;
        row.ok_or_else(|| QwenPawError::NotFound(format!("Avatar '{identifier}' not found")))
    }
}

fn detect_image_mime(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Runtime / OAuth / Backup / Community Transient State
// ---------------------------------------------------------------------------

/// Connected shared-runtime client registration (`POST /api/runtime/connect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeClientEntry {
    pub client_id: String,
    pub client: String,
    pub installation: String,
    pub control_port: Option<u16>,
    #[serde(skip_serializing)]
    pub control_token: String,
}

/// In-memory OAuth session record (`/api/providers/{id}/oauth/*` & ChatGPT).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OAuthSessionRecord {
    pub state: String,
    pub provider_id: String,
    pub status: String,
    pub error: Option<String>,
    pub authorize_url: String,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

/// Backup job snapshot + SSE event queue for `/api/backups/stream`.
#[derive(Debug, Clone)]
pub struct BackupJobState {
    pub snapshot: BackupJobSnapshot,
    pub events: Vec<Value>,
}

/// Community connection telemetry/status tracking for `/api/community/*`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CommunityConnectionState {
    pub connected: bool,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Background chat task state for `/api/console/chat/task` and `/api/console/chat/task/{task_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsoleBackgroundTask {
    pub status: String,
    #[serde(default)]
    pub started_at: Option<f64>,
    #[serde(default)]
    pub finished_at: Option<f64>,
    #[serde(default)]
    pub result: Option<Value>,
}

// ---------------------------------------------------------------------------
// AppState
// ---------------------------------------------------------------------------

/// Complete shared state passed to every Axum router and middleware via `Arc<AppState>`.
pub struct AppState {
    // Paths
    pub working_dir: PathBuf,
    pub secret_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub console_static_dir: PathBuf,

    // Startup & Readiness
    pub startup_time: Instant,
    pub startup_ready: Arc<AtomicBool>,
    pub startup_notify: Arc<Notify>,
    pub market_ready: Arc<AtomicBool>,
    pub market_startup_failed: Arc<AtomicBool>,
    pub pawapp_scan_pending: Arc<AtomicBool>,
    pub restore_in_progress: Arc<AtomicBool>,
    pub should_exit: Arc<AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
    pub runtime_instance_id: String,

    // Middleware overrides (None = read env dynamically)
    pub runtime_token_override: Option<String>,
    pub cors_origins_override: Option<Vec<String>>,

    // Core Stores & Security
    pub secret_store: Arc<SecretStore>,
    pub value_cipher: Arc<SecurityValueCipher>,
    pub config_store: ConfigStore,
    pub env_store: EnvStore,
    pub auth_service: Arc<AuthService>,
    pub login_limiter: Arc<Mutex<LoginRateLimiter>>,

    // Providers & OAuth
    pub provider_manager: Arc<ProviderManager>,
    pub provider_oauth: Arc<tokio::sync::Mutex<HashMap<String, OAuthSessionRecord>>>,

    // Multi-Agent & Runtime Services
    pub multi_agent_manager: Arc<MultiAgentManager>,
    pub approval_service: Arc<ApprovalService>,
    pub tool_call_tracker: Arc<ToolCallTracker>,
    pub token_usage: Arc<TokenUsageManager>,
    pub agent_stats: Arc<AgentStatsStore>,
    pub import_job_manager: Arc<ImportJobManager>,
    pub terminal_manager: Arc<TerminalManager>,

    // Skills, Plugins, Market, Channels, Mail
    pub skill_manager: Arc<SkillManager>,
    pub plugin_registry: Arc<RwLock<PluginRegistry>>,
    pub market_service: Arc<RwLock<MarketService>>,
    pub channel_access_control: Arc<ChannelAccessControl>,
    pub channel_manager: Arc<ChannelManager>,
    pub mail_access_control: Arc<MailAccessControl>,
    pub qr_sessions: Arc<ChannelQrSessionStore>,

    // Inbox, Notifications, Push, Avatars
    pub console_push: Arc<ConsolePushStore>,
    pub console_bg_tasks: Arc<tokio::sync::RwLock<HashMap<String, ConsoleBackgroundTask>>>,
    pub notification_store: Arc<NotificationStore>,
    pub inbox: Arc<InboxStore>,
    pub inbox_trace: Arc<InboxTraceStore>,
    pub avatar_store: Arc<AvatarStore>,

    // Backups & Browser
    pub backup_manager: Arc<BackupManager>,
    pub backup_jobs: Arc<tokio::sync::RwLock<HashMap<String, BackupJobState>>>,
    pub browser_kernel: Arc<BrowserKernelManager>,
    pub chrome_bridge: Arc<ChromeBridgeHub>,

    // Hub, Relay & Runtime Clients
    pub hub_control: Arc<HubControlService>,
    pub relay_runs: Arc<Mutex<RelayRuns>>,
    pub platform_connection: Arc<tokio::sync::RwLock<Option<Arc<PlatformRuntimeConnection>>>>,
    pub runtime_clients: Arc<tokio::sync::RwLock<HashMap<String, RuntimeClientEntry>>>,
    pub community_state: Arc<tokio::sync::RwLock<CommunityConnectionState>>,
    pub http_client: reqwest::Client,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("working_dir", &self.working_dir)
            .field("secret_dir", &self.secret_dir)
            .field("console_static_dir", &self.console_static_dir)
            .field("startup_ready", &self.startup_ready.load(Ordering::Relaxed))
            .finish()
    }
}

impl AppState {
    /// Construct [`AppState`] using environment-resolved `QWENPAW_WORKING_DIR`,
    /// `QWENPAW_SECRET_DIR`, `QWENPAW_BACKUP_DIR`, and `QWENPAW_CONSOLE_STATIC_DIR`.
    pub async fn from_env() -> Result<Arc<Self>> {
        let working_dir = resolve_working_dir();
        Self::from_working_dir(working_dir).await
    }

    /// Construct [`AppState`] rooted at `working_dir` (resolving `secret_dir` and
    /// `backup_dir` via `resolve_secret_dir` / `resolve_backup_dir`), initialize
    /// default + QA agents, load `"default"`, and set `startup_ready = true`.
    pub async fn from_working_dir(working_dir: impl Into<PathBuf>) -> Result<Arc<Self>> {
        let working_dir = working_dir.into();
        let secret_dir = resolve_secret_dir(&working_dir);
        let backup_dir = resolve_backup_dir(&working_dir);
        Self::from_dirs(working_dir, secret_dir, backup_dir, None).await
    }

    /// Construct [`AppState`] with explicit directories (ideal for isolated tests).
    pub async fn from_dirs(
        working_dir: impl Into<PathBuf>,
        secret_dir: impl Into<PathBuf>,
        backup_dir: impl Into<PathBuf>,
        console_static_dir: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let startup_time = Instant::now();
        let working_dir = working_dir.into();
        let secret_dir = secret_dir.into();
        let backup_dir = backup_dir.into();
        let console_static_dir = console_static_dir.unwrap_or_else(resolve_console_static_dir);

        fs::create_dir_all(&working_dir)?;
        fs::create_dir_all(&secret_dir)?;

        let secret_store = Arc::new(SecretStore::new(secret_dir.clone()));
        let value_cipher = Arc::new(SecurityValueCipher::new(Arc::clone(&secret_store)));
        let secret_resolver = Arc::new(SecuritySecretResolver::new(Arc::clone(&secret_store)));
        let config_store = value_cipher.open_config_store(&working_dir);
        let env_store = value_cipher.open_env_store(secret_dir.join("envs.json"));

        let cfg = config_store.load_config().unwrap_or_default();
        let auth_proxy_cfg = qwenpaw_security::AuthProxyConfig {
            trusted_proxies: cfg.security.trusted_proxies.clone(),
            allow_no_auth_hosts: cfg.security.allow_no_auth_hosts.clone(),
        };
        let auth_service = Arc::new(
            AuthService::with_secret_store(secret_dir.clone(), Arc::clone(&secret_store))
                .with_proxy_config(auth_proxy_cfg),
        );
        let _ = auth_service.auto_register_from_env();

        let provider_manager = Arc::new(ProviderManager::new(&secret_dir, secret_resolver)?);
        let multi_agent_manager = MultiAgentManager::open_in_dirs(&working_dir, &secret_dir);
        multi_agent_manager.ensure_default_agent()?;
        multi_agent_manager.ensure_builtin_qa_agent()?;
        multi_agent_manager.get_agent("default").await?;

        let approval_service = Arc::new(ApprovalService::new());
        let tool_call_tracker = Arc::new(ToolCallTracker::new());
        let token_usage = Arc::new(TokenUsageManager::new(working_dir.join("token_usage.json")));
        let agent_stats = Arc::new(AgentStatsStore::new(working_dir.join("agent_stats.json")));
        let import_service = Arc::new(ProviderImportService::new());
        let import_job_manager = Arc::new(ImportJobManager::with_service(import_service));
        let terminal_manager = Arc::new(TerminalManager::new());

        let scan_hook = Arc::new(ScannerSkillHook::with_working_dir(
            &working_dir,
            ScanMode::Block,
        ));
        let skill_manager = Arc::new(
            SkillManager::new(
                working_dir.join("workspaces/default"),
                working_dir.join("skill_pool"),
            )
            .with_scan_hook(scan_hook),
        );

        let plugins_dir = working_dir.join("plugins");
        let mut plugin_reg = PluginRegistry::new(Some(plugins_dir.join("plugin_state.json")));
        let _ = plugin_reg.discover(std::slice::from_ref(&plugins_dir));
        let plugin_registry = Arc::new(RwLock::new(plugin_reg));
        let market_service = Arc::new(RwLock::new(MarketService::new()));

        let channel_access_control =
            Arc::new(ChannelAccessControl::for_workspace(Some(&working_dir)));
        let channel_manager = Arc::new(ChannelManager::new(Arc::clone(&channel_access_control)));
        let mail_access_control =
            Arc::new(MailAccessControl::new(working_dir.join("mail_acl.json"))?);
        let qr_sessions = Arc::new(ChannelQrSessionStore::new());

        let console_push = Arc::new(ConsolePushStore::new());
        let notification_store = Arc::new(NotificationStore::new());
        let inbox = Arc::new(InboxStore::new(
            working_dir.join("inbox_events.json"),
            Some((*notification_store).clone()),
        ));
        let inbox_trace = Arc::new(InboxTraceStore::new(working_dir.join("inbox_traces")));
        let avatar_store = Arc::new(AvatarStore::open(
            working_dir.join("profile").join("avatars.sqlite3"),
        )?);

        let backup_manager = Arc::new(BackupManager::new(&backup_dir));
        let chrome_bridge = Arc::new(ChromeBridgeHub::with_config(
            working_dir.join("nm-bridge.json"),
            qwenpaw_browser::DEFAULT_WS_URL.to_string(),
        ));
        let browser_runtime_cfg = BrowserRuntimeConfig {
            experimental: cfg.browser.experimental,
            backend: cfg.browser.backend.clone(),
            identity: cfg.browser.identity.clone(),
            cdp_url: cfg.browser.cdp_url.clone(),
            cdp_port: cfg.browser.cdp_port,
            engine: cfg.browser.engine.clone(),
            channel: cfg.browser.channel.clone(),
            executable_path: cfg.browser.executable_path.clone(),
            headless: cfg.browser.headless.clone(),
            context: cfg.browser.context.clone(),
            user_data_dir: cfg.browser.user_data_dir.clone(),
            args: cfg.browser.args.clone(),
            viewport: cfg.browser.viewport,
            proxy: cfg.browser.proxy.clone(),
            use_system_default: cfg.browser.use_system_default,
            idle_ttl_seconds: cfg.browser.idle_ttl_seconds,
            session_idle_ttl_seconds: cfg.browser.session_idle_ttl_seconds,
            exec_timeout_seconds: cfg.browser.exec_timeout_seconds,
        };
        let browser_kernel = Arc::new(BrowserKernelManager::new(
            browser_runtime_cfg,
            Arc::clone(&chrome_bridge),
        ));

        let hub_control = Arc::new(HubControlService::open(working_dir.join("hub_control.db"))?);
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| QwenPawError::ExternalService(format!("HTTP client init failed: {e}")))?;

        let startup_ready = Arc::new(AtomicBool::new(true));
        let startup_notify = Arc::new(Notify::new());
        startup_notify.notify_waiters();

        Ok(Arc::new(Self {
            working_dir,
            secret_dir,
            backup_dir,
            console_static_dir,
            startup_time,
            startup_ready,
            startup_notify,
            market_ready: Arc::new(AtomicBool::new(true)),
            market_startup_failed: Arc::new(AtomicBool::new(false)),
            pawapp_scan_pending: Arc::new(AtomicBool::new(false)),
            restore_in_progress: Arc::new(AtomicBool::new(false)),
            should_exit: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            runtime_instance_id: Uuid::new_v4().simple().to_string(),
            runtime_token_override: None,
            cors_origins_override: None,
            secret_store,
            value_cipher,
            config_store,
            env_store,
            auth_service,
            login_limiter: Arc::new(Mutex::new(LoginRateLimiter::new())),
            provider_manager,
            provider_oauth: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            multi_agent_manager,
            approval_service,
            tool_call_tracker,
            token_usage,
            agent_stats,
            import_job_manager,
            terminal_manager,
            skill_manager,
            plugin_registry,
            market_service,
            channel_access_control,
            channel_manager,
            mail_access_control,
            qr_sessions,
            console_push,
            console_bg_tasks: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            notification_store,
            inbox,
            inbox_trace,
            avatar_store,
            backup_manager,
            backup_jobs: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            browser_kernel,
            chrome_bridge,
            hub_control,
            relay_runs: Arc::new(Mutex::new(RelayRuns::new())),
            platform_connection: Arc::new(tokio::sync::RwLock::new(None)),
            runtime_clients: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            community_state: Arc::new(
                tokio::sync::RwLock::new(CommunityConnectionState::default()),
            ),
            http_client,
        }))
    }

    /// Return whether the web console `index.html` is currently present on disk.
    pub fn is_console_installed(&self) -> bool {
        self.console_static_dir.is_dir() && self.console_static_dir.join("index.html").is_file()
    }

    /// Return rounded uptime in seconds since [`AppState`] creation.
    pub fn uptime_seconds(&self) -> f64 {
        (self.startup_time.elapsed().as_secs_f64() * 100.0).round() / 100.0
    }

    /// Return the IDs of all currently loaded agent workspaces in configured order.
    pub async fn agents_loaded(&self) -> Vec<String> {
        let mut loaded = Vec::new();
        if let Ok(list) = self.multi_agent_manager.list_agents_summary() {
            for summary in list.agents {
                if self
                    .multi_agent_manager
                    .get_loaded_agent(&summary.id)
                    .await
                    .is_some()
                {
                    loaded.push(summary.id);
                }
            }
        }
        if loaded.is_empty()
            && self
                .multi_agent_manager
                .get_loaded_agent("default")
                .await
                .is_some()
        {
            loaded.push("default".to_string());
        }
        loaded
    }

    /// Start all remaining enabled configured agents (such as `QwenPaw_QA_Agent_0.2`)
    /// after the core `"default"` agent is ready.
    pub async fn start_background_agents(&self) {
        if let Ok(list) = self.multi_agent_manager.list_agents_summary() {
            for summary in list.agents {
                if summary.enabled && summary.id != "default" {
                    let _ = self.multi_agent_manager.get_agent(&summary.id).await;
                }
            }
        }
    }

    /// Return the browser kernel typed as `Arc<dyn BrowserService>`.
    pub fn browser_service(&self) -> Arc<dyn BrowserService> {
        Arc::clone(&self.browser_kernel) as Arc<dyn BrowserService>
    }

    /// Return the effective runtime internal boundary token (override or env).
    pub fn runtime_internal_token(&self) -> String {
        if let Some(ref tok) = self.runtime_token_override {
            return tok.clone();
        }
        EnvVarLoader::get_str("QWENPAW_RUNTIME_INTERNAL_TOKEN", "")
    }

    /// Return effective CORS allowed origins (override or `QWENPAW_CORS_ORIGINS` env).
    pub fn cors_origins(&self) -> Vec<String> {
        if let Some(ref list) = self.cors_origins_override {
            return list.clone();
        }
        EnvVarLoader::get_str("QWENPAW_CORS_ORIGINS", "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }
}

/// Resolve the target agent ID using precedence:
/// `explicit_param > path_agent_id > X-Agent-Id header > config.agents.active_agent > "default"`.
pub fn resolve_agent_id(
    state: &AppState,
    headers: &HeaderMap,
    path_agent_id: Option<&str>,
    explicit_param: Option<&str>,
) -> String {
    if let Some(id) = explicit_param.map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_string();
    }
    if let Some(id) = path_agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_string();
    }
    if let Some(hdr) = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return hdr.to_string();
    }
    if let Ok(cfg) = state.config_store.load_config() {
        let active = cfg.agents.active_agent.trim();
        if !active.is_empty() {
            return active.to_string();
        }
    }
    "default".to_string()
}

/// Resolve and lazily load the target [`Workspace`] using precedence:
/// `path_agent_id > X-Agent-Id header > config.agents.active_agent > "default"`.
pub async fn resolve_agent_workspace(
    state: &AppState,
    headers: &HeaderMap,
    path_agent_id: Option<&str>,
) -> ApiResult<Arc<Workspace>> {
    resolve_agent_workspace_explicit(state, headers, path_agent_id, None).await
}

/// Variant of [`resolve_agent_workspace`] supporting an explicit query/body override parameter.
pub async fn resolve_agent_workspace_explicit(
    state: &AppState,
    headers: &HeaderMap,
    path_agent_id: Option<&str>,
    explicit_param: Option<&str>,
) -> ApiResult<Arc<Workspace>> {
    if state.restore_in_progress.load(Ordering::Acquire) {
        return Err(ApiError::service_unavailable(
            "Backup restore in progress; workspaces are temporarily unavailable",
        ));
    }
    let agent_id = resolve_agent_id(state, headers, path_agent_id, explicit_param);
    state
        .multi_agent_manager
        .get_agent(&agent_id)
        .await
        .map_err(|err| match err {
            QwenPawError::UnknownAgent(_) => ApiError::agent_not_found(&agent_id),
            QwenPawError::AgentState(ref msg) if msg.contains("is disabled") => {
                ApiError::agent_disabled(&agent_id)
            }
            other => ApiError::from(other),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use tempfile::tempdir;

    #[tokio::test]
    async fn app_state_from_dirs_initializes_default_agent_and_resolves_workspace() {
        let tmp = tempdir().unwrap();
        let ws = tmp.path().join("work");
        let sec = tmp.path().join("secret");
        let bak = tmp.path().join("backups");
        let dist = tmp.path().join("missing_dist");

        let state = AppState::from_dirs(&ws, &sec, &bak, Some(dist))
            .await
            .unwrap();
        assert!(state.startup_ready.load(Ordering::Acquire));
        assert_eq!(state.agents_loaded().await, vec!["default"]);
        assert!(!state.is_console_installed());

        // Default resolution
        let headers = HeaderMap::new();
        let resolved = resolve_agent_workspace(&state, &headers, None)
            .await
            .unwrap();
        assert_eq!(resolved.agent_id, "default");

        // Header precedence over default, path precedence over header, explicit over path
        let mut h_with_agent = HeaderMap::new();
        h_with_agent.insert(
            "X-Agent-Id",
            HeaderValue::from_static("QwenPaw_QA_Agent_0.2"),
        );
        assert_eq!(
            resolve_agent_id(&state, &h_with_agent, None, None),
            "QwenPaw_QA_Agent_0.2"
        );
        assert_eq!(
            resolve_agent_id(&state, &h_with_agent, Some("custom_a"), None),
            "custom_a"
        );
        assert_eq!(
            resolve_agent_id(&state, &h_with_agent, Some("custom_a"), Some("explicit_b")),
            "explicit_b"
        );

        // Missing agent -> 404 {"detail":"Agent 'missing' not found"}
        let err = resolve_agent_workspace(&state, &headers, Some("missing"))
            .await
            .unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(
            err.detail,
            crate::error::ApiErrorDetail::Message("Agent 'missing' not found".into())
        );

        // Disabled agent -> 403 {"detail":"Agent 'QwenPaw_QA_Agent_0.2' is disabled"}
        state
            .multi_agent_manager
            .toggle_agent("QwenPaw_QA_Agent_0.2", false)
            .await
            .unwrap();
        let err = resolve_agent_workspace(&state, &headers, Some("QwenPaw_QA_Agent_0.2"))
            .await
            .unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(
            err.detail,
            crate::error::ApiErrorDetail::Message(
                "Agent 'QwenPaw_QA_Agent_0.2' is disabled".into()
            )
        );

        // Restoring -> 503
        state.restore_in_progress.store(true, Ordering::Release);
        let err = resolve_agent_workspace(&state, &headers, None)
            .await
            .unwrap_err();
        assert_eq!(err.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn avatar_store_and_login_rate_limiter_work() {
        let tmp = tempdir().unwrap();
        let store = AvatarStore::open(tmp.path().join("avatars.sqlite3")).unwrap();
        let mut png_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        png_bytes.extend_from_slice(&[0u8; 32]);
        let prof = store.upload("console", &png_bytes).unwrap();
        let id = prof.selected.clone().unwrap();
        assert_eq!(prof.history.len(), 1);
        let (raw, mime) = store.image("console", &id).unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(raw, png_bytes);

        let mut limiter = LoginRateLimiter::new();
        for _ in 0..5 {
            assert!(!limiter.is_user_locked("admin"));
            limiter.record_login_attempt("10.0.0.5", "admin", false);
        }
        assert!(limiter.is_user_locked("admin"));
        limiter.clear_user_failed_attempts("admin");
        assert!(!limiter.is_user_locked("admin"));
    }
}
