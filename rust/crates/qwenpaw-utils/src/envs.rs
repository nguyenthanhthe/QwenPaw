//! Persistent environment variable store (`SECRET_DIR/envs.json`) and key registry.
//!
//! Mirrors `src/qwenpaw/envs/{store,registry}.py` and
//! `src/qwenpaw/utils/runtime_environment.py`.

#![forbid(unsafe_code)]

use crate::json::write_json_atomic;
use crate::shell::parse_shell_memory_limit;
use chrono::Utc;
use qwenpaw_types::constants::secret_dir;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Key registry & validation (`src/qwenpaw/envs/registry.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvMutability {
    HotRuntime,
    StartupOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvReadonlyReason {
    Startup,
    InitialDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvValueType {
    String,
    Float,
    Integer,
    Boolean,
}

/// Metadata describing ownership and runtime mutability of a known QwenPaw env var.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvVarSpec {
    pub key: &'static str,
    pub default: &'static str,
    pub mutability: EnvMutability,
    pub value_type: EnvValueType,
    pub readonly_reason_code: Option<EnvReadonlyReason>,
}

impl EnvVarSpec {
    pub const fn editable(&self) -> bool {
        matches!(self.mutability, EnvMutability::HotRuntime)
    }
}

pub const ENV_VAR_SPECS: &[EnvVarSpec] = &[
    EnvVarSpec {
        key: "QWENPAW_SHELL_MEMORY_LIMIT_MB",
        default: "0",
        mutability: EnvMutability::HotRuntime,
        value_type: EnvValueType::String,
        readonly_reason_code: None,
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_STREAM_FIRST_CONTENT_TIMEOUT",
        default: "30",
        mutability: EnvMutability::HotRuntime,
        value_type: EnvValueType::Float,
        readonly_reason_code: None,
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_STREAM_IDLE_TIMEOUT",
        default: "30",
        mutability: EnvMutability::HotRuntime,
        value_type: EnvValueType::Float,
        readonly_reason_code: None,
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_MAX_RETRIES",
        default: "3",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Integer,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_BACKOFF_BASE",
        default: "1",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Float,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_BACKOFF_CAP",
        default: "10",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Float,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_MAX_CONCURRENT",
        default: "10",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Integer,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_MAX_QPM",
        default: "600",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Integer,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_RATE_LIMIT_PAUSE",
        default: "5",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Float,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_RATE_LIMIT_JITTER",
        default: "1",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Float,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_LLM_ACQUIRE_TIMEOUT",
        default: "300",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Float,
        readonly_reason_code: Some(EnvReadonlyReason::InitialDefault),
    },
    EnvVarSpec {
        key: "QWENPAW_WORKING_DIR",
        default: "~/.qwenpaw",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::String,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_SECRET_DIR",
        default: "~/.qwenpaw.secret",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::String,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_CONFIG_FILE",
        default: "config.json",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::String,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_JOBS_FILE",
        default: "jobs.json",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::String,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_CHATS_FILE",
        default: "chats.json",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::String,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_OPENAPI_DOCS",
        default: "false",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Boolean,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
    EnvVarSpec {
        key: "QWENPAW_RUNNING_IN_CONTAINER",
        default: "false",
        mutability: EnvMutability::StartupOnly,
        value_type: EnvValueType::Boolean,
        readonly_reason_code: Some(EnvReadonlyReason::Startup),
    },
];

const INTERNAL_KEYS: &[&str] = &[
    "QWENPAW_DEPENDENCY_STATE_DIR",
    "QWENPAW_RUNTIME_INTERNAL_TOKEN",
    "QWENPAW_RUNTIME_READY_FILE",
    "QWENPAW_INTERNAL_HOST_API_PORT",
];

const PROTECTED_BOOTSTRAP_KEYS: &[&str] = &[
    "QWENPAW_WORKING_DIR",
    "QWENPAW_SECRET_DIR",
    "QWENPAW_DEPENDENCY_STATE_DIR",
    "QWENPAW_RUNTIME_INTERNAL_TOKEN",
    "QWENPAW_RUNTIME_READY_FILE",
    "QWENPAW_INTERNAL_HOST_API_PORT",
];

const CONTROL_NAMES: &[&str] = &[
    "BASH_ENV",
    "BASHOPTS",
    "COMSPEC",
    "ENV",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "PATH",
    "PATHEXT",
    "PSMODULEPATH",
    "SHELL",
    "SHELLOPTS",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "VIRTUAL_ENV",
    "WINDIR",
    "ZDOTDIR",
];

const CONTROL_PREFIXES: &[&str] = &[
    "CONDA_",
    "DYLD_",
    "LD_",
    "PIP_",
    "PYTHON",
    "UV_",
    "QWENPAW_",
    "BASH_FUNC_",
];

/// Return the portable case-insensitive identity for an environment variable key.
pub fn env_key_identity(key: &str) -> String {
    key.to_uppercase()
}

/// Look up a known [`EnvVarSpec`] by exact key.
pub fn get_env_var_spec(key: &str) -> Option<&'static EnvVarSpec> {
    ENV_VAR_SPECS.iter().find(|s| s.key == key)
}

/// Return whether `key` is reserved for internal runtime use.
pub fn is_internal_env_key(key: &str) -> bool {
    let id = env_key_identity(key);
    INTERNAL_KEYS.contains(&id.as_str())
}

/// Return whether persisted data must not override a startup value.
pub fn is_bootstrap_protected_env_key(key: &str) -> bool {
    let id = env_key_identity(key);
    PROTECTED_BOOTSTRAP_KEYS.contains(&id.as_str())
}

/// Reject interpreter, installer, shell, and boundary control settings in managed runtimes.
pub fn user_environment_key_allowed(name: &str) -> bool {
    let id = env_key_identity(name);
    !CONTROL_NAMES.contains(&id.as_str()) && !CONTROL_PREFIXES.iter().any(|p| id.starts_with(p))
}

/// Pure variant of [`is_managed_control_key`] with explicit `managed_runtime` flag.
pub fn is_managed_control_key_in_runtime(key: &str, managed_runtime: bool) -> bool {
    if !managed_runtime {
        return false;
    }
    let editable = get_env_var_spec(key).is_some_and(EnvVarSpec::editable);
    !(user_environment_key_allowed(key) || editable)
}

/// Protect the launch contract when `QWENPAW_RUNTIME_ID` is set.
pub fn is_managed_control_key(key: &str) -> bool {
    let managed = env::var("QWENPAW_RUNTIME_ID")
        .ok()
        .is_some_and(|v| !v.is_empty());
    is_managed_control_key_in_runtime(key, managed)
}

/// Reject keys that differ only by ASCII/Unicode case.
pub fn validate_unique_env_keys<'a, I>(keys: I) -> Result<()>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen: HashMap<String, &'a str> = HashMap::new();
    for key in keys {
        let id = env_key_identity(key);
        if let Some(&existing) = seen.get(&id) {
            if existing != key {
                return Err(QwenPawError::Validation(format!(
                    "Environment variable names conflict: {existing}, {key}"
                )));
            }
        }
        seen.insert(id, key);
    }
    Ok(())
}

fn is_valid_env_key_syntax(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Reject malformed, lowercase `QWENPAW_*`, internal, and read-only keys.
pub fn validate_env_key(key: &str) -> Result<()> {
    if !is_valid_env_key_syntax(key) {
        return Err(QwenPawError::Validation(format!(
            "Invalid environment variable name: {key}"
        )));
    }
    let id = env_key_identity(key);
    if id.starts_with("QWENPAW_") && key != id {
        return Err(QwenPawError::Validation(format!(
            "QwenPaw environment variable must be uppercase: {key}"
        )));
    }
    if is_internal_env_key(key) || is_managed_control_key(key) {
        return Err(QwenPawError::Validation(format!(
            "Environment variable is managed internally: {key}"
        )));
    }
    if let Some(spec) = get_env_var_spec(&id) {
        if !spec.editable() {
            return Err(QwenPawError::Validation(format!(
                "Environment variable is read-only: {key}"
            )));
        }
    }
    Ok(())
}

/// Validate the text value of a known editable setting.
pub fn validate_env_value(key: &str, value: &str) -> Result<()> {
    let Some(spec) = get_env_var_spec(key) else {
        return Ok(());
    };
    if key == "QWENPAW_SHELL_MEMORY_LIMIT_MB" {
        parse_shell_memory_limit(value)?;
    }
    match spec.value_type {
        EnvValueType::Float => {
            let parsed = value
                .trim()
                .parse::<f64>()
                .map_err(|_| QwenPawError::Validation(format!("Invalid float value for {key}")))?;
            if parsed < 0.0 || !parsed.is_finite() {
                return Err(QwenPawError::Validation(format!(
                    "Invalid float value for {key}"
                )));
            }
        }
        EnvValueType::Integer => {
            value.trim().parse::<i64>().map_err(|_| {
                QwenPawError::Validation(format!("Invalid integer value for {key}"))
            })?;
        }
        EnvValueType::String | EnvValueType::Boolean => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Value cipher hook (decouples `qwenpaw-utils` from `qwenpaw-security`)
// ---------------------------------------------------------------------------

/// Optional value encryption codec plugged into [`EnvStore`].
pub trait ValueCipher: Send + Sync {
    fn is_encrypted(&self, value: &str) -> bool;
    fn encrypt(&self, plaintext: &str) -> Result<String>;
    fn decrypt(&self, stored: &str) -> Result<String>;
}

/// Pass-through codec used when no cipher is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlaintextCipher;

impl ValueCipher for PlaintextCipher {
    fn is_encrypted(&self, _value: &str) -> bool {
        false
    }

    fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(plaintext.to_string())
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        Ok(stored.to_string())
    }
}

// ---------------------------------------------------------------------------
// Process env synchronization + EnvStore (`SECRET_DIR/envs.json`)
// ---------------------------------------------------------------------------

fn env_store_lock() -> &'static Mutex<HashMap<String, Option<String>>> {
    static HOST_ENV_VALUES: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    HOST_ENV_VALUES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn chmod_best_effort(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn prepare_secret_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        chmod_best_effort(parent, 0o700);
    }
    Ok(())
}

fn quarantine_corrupt_envs(path: &Path) -> Result<()> {
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "envs.json".to_string());
    let quarantined = path.with_file_name(format!("{file_name}.corrupt-{ts}-{suffix}"));
    fs::rename(path, &quarantined)?;
    chmod_best_effort(&quarantined, 0o600);
    Ok(())
}

fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        other => other.to_string(),
    }
}

/// Persistent `SECRET_DIR/envs.json` manager with `0o600` atomic writes,
/// corrupt-file quarantine, key validation, and optional encryption codec.
pub struct EnvStore {
    path: PathBuf,
    cipher: Arc<dyn ValueCipher>,
    sync_process_env: bool,
}

impl EnvStore {
    /// Open an `EnvStore` at `path` using [`PlaintextCipher`] and process-env sync enabled.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            cipher: Arc::new(PlaintextCipher),
            sync_process_env: true,
        }
    }

    /// Open an `EnvStore` with a custom [`ValueCipher`] (e.g. Fernet from `qwenpaw-security`).
    pub fn with_cipher(path: impl Into<PathBuf>, cipher: Arc<dyn ValueCipher>) -> Self {
        Self {
            path: path.into(),
            cipher,
            sync_process_env: true,
        }
    }

    /// Control whether mutations synchronize into the current process environment.
    pub fn with_process_sync(mut self, enabled: bool) -> Self {
        self.sync_process_env = enabled;
        self
    }

    /// Default path: `SECRET_DIR/envs.json`.
    pub fn default_path() -> PathBuf {
        secret_dir().join("envs.json")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load all persisted environment variables, quarantining corrupt JSON files.
    pub fn load(&self) -> Result<BTreeMap<String, String>> {
        let _guard = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        self.load_unlocked(false)
    }

    fn load_unlocked(&self, fail_on_io_error: bool) -> Result<BTreeMap<String, String>> {
        if self.path.exists() && !self.path.is_file() {
            return Ok(BTreeMap::new());
        }
        if !self.path.is_file() {
            return Ok(BTreeMap::new());
        }
        let raw_text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) => {
                if fail_on_io_error {
                    return Err(QwenPawError::Io(err));
                }
                return Ok(BTreeMap::new());
            }
        };

        let parsed: Value = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(_) => {
                quarantine_corrupt_envs(&self.path)?;
                return Ok(BTreeMap::new());
            }
        };
        let Some(obj) = parsed.as_object() else {
            quarantine_corrupt_envs(&self.path)?;
            return Ok(BTreeMap::new());
        };

        let mut out = BTreeMap::new();
        for (k, v) in obj {
            let stored = json_value_to_string(v);
            let plain = match self.cipher.decrypt(&stored) {
                Ok(p) => p,
                Err(_) => {
                    quarantine_corrupt_envs(&self.path)?;
                    return Ok(BTreeMap::new());
                }
            };
            out.insert(k.clone(), plain);
        }
        Ok(out)
    }

    fn save_unlocked(
        &self,
        envs: &BTreeMap<String, String>,
        old: &BTreeMap<String, String>,
        host_env: &mut HashMap<String, Option<String>>,
    ) -> Result<()> {
        validate_unique_env_keys(envs.keys().map(String::as_str))?;
        for (key, value) in envs {
            if is_internal_env_key(key) {
                if old.get(key) != Some(value) {
                    return Err(QwenPawError::Validation(format!(
                        "Environment variable is managed: {key}"
                    )));
                }
            } else if is_managed_control_key(key) {
                return Err(QwenPawError::Validation(format!(
                    "Environment variable is managed: {key}"
                )));
            }
        }
        if self.path.exists() && !self.path.is_file() {
            return Err(QwenPawError::Storage(format!(
                "envs.json path exists but is not a regular file: {}",
                self.path.display()
            )));
        }

        prepare_secret_parent(&self.path)?;
        let mut encrypted = BTreeMap::new();
        for (k, v) in envs {
            let encoded = if !v.is_empty() && !self.cipher.is_encrypted(v) {
                self.cipher.encrypt(v)?
            } else {
                v.clone()
            };
            encrypted.insert(k.clone(), encoded);
        }
        write_json_atomic(&self.path, &encrypted, Some(0o600))?;

        if self.sync_process_env {
            sync_process_environ(old, envs, host_env);
        }
        Ok(())
    }

    /// Replace the persisted `envs.json` mapping atomically.
    pub fn save(&self, envs: &BTreeMap<String, String>) -> Result<()> {
        let mut host_env = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        let old = self.load_unlocked(true)?;
        self.save_unlocked(envs, &old, &mut host_env)
    }

    /// Set a single key and return the updated mapping.
    pub fn set(&self, key: &str, value: &str) -> Result<BTreeMap<String, String>> {
        let mut host_env = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        let old = self.load_unlocked(true)?;
        let mut next = old.clone();
        next.insert(key.to_string(), value.to_string());
        self.save_unlocked(&next, &old, &mut host_env)?;
        Ok(next)
    }

    /// Merge `updates` atomically and return the updated mapping.
    pub fn update(&self, updates: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
        let mut host_env = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        let old = self.load_unlocked(true)?;
        let mut next = old.clone();
        for (k, v) in updates {
            next.insert(k.clone(), v.clone());
        }
        self.save_unlocked(&next, &old, &mut host_env)?;
        Ok(next)
    }

    /// Delete `key` if present and return the updated mapping.
    pub fn delete(&self, key: &str) -> Result<BTreeMap<String, String>> {
        let mut host_env = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        let old = self.load_unlocked(true)?;
        let mut next = old.clone();
        next.remove(key);
        self.save_unlocked(&next, &old, &mut host_env)?;
        Ok(next)
    }

    /// Load `envs.json` and apply bootstrap-safe entries into the current process env.
    pub fn load_into_process(&self) -> Result<BTreeMap<String, String>> {
        let mut host_env = env_store_lock().lock().unwrap_or_else(|e| e.into_inner());
        let envs = self.load_unlocked(false)?;
        let bootstrap_safe: BTreeMap<String, String> = envs
            .iter()
            .filter(|(k, _)| !is_bootstrap_protected_env_key(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        apply_to_process_environ(&bootstrap_safe, true, &mut host_env);
        Ok(envs)
    }
}

fn apply_to_process_environ(
    envs: &BTreeMap<String, String>,
    overwrite: bool,
    host_env: &mut HashMap<String, Option<String>>,
) {
    let mut seen: HashSet<String> = HashSet::new();
    for (key, value) in envs {
        if is_internal_env_key(key) || is_managed_control_key(key) {
            continue;
        }
        let identity = env_key_identity(key);
        if !seen.insert(identity.clone()) {
            continue;
        }
        let host_key = if cfg!(windows) { identity } else { key.clone() };
        host_env
            .entry(host_key)
            .or_insert_with(|| env::var(key).ok());
        if !overwrite && env::var_os(key).is_some() {
            continue;
        }
        env::set_var(key, value);
    }
}

fn remove_from_process_environ(key: &str, host_env: &HashMap<String, Option<String>>) {
    if is_internal_env_key(key) {
        return;
    }
    let host_key = if cfg!(windows) {
        env_key_identity(key)
    } else {
        key.to_string()
    };
    match host_env.get(&host_key).and_then(|v| v.as_deref()) {
        Some(inherited) => env::set_var(key, inherited),
        None => env::remove_var(key),
    }
}

fn sync_process_environ(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
    host_env: &mut HashMap<String, Option<String>>,
) {
    for (key, old_val) in old {
        if !new.contains_key(key) && env::var(key).ok().as_deref() == Some(old_val.as_str()) {
            remove_from_process_environ(key, host_env);
        }
    }
    apply_to_process_environ(new, true, host_env);
}

// ---------------------------------------------------------------------------
// Module-level convenience functions matching #11
// ---------------------------------------------------------------------------

/// Load `SECRET_DIR/envs.json` (or `path` if given).
pub fn load_envs(path: Option<&Path>) -> Result<BTreeMap<String, String>> {
    let store = EnvStore::new(path.map_or_else(EnvStore::default_path, Path::to_path_buf));
    store.load()
}

/// Save `envs` to `SECRET_DIR/envs.json` (or `path` if given) and sync to process env.
pub fn save_envs(envs: &BTreeMap<String, String>, path: Option<&Path>) -> Result<()> {
    let store = EnvStore::new(path.map_or_else(EnvStore::default_path, Path::to_path_buf));
    store.save(envs)
}

/// Load `SECRET_DIR/envs.json` and inject bootstrap-safe entries into process env.
pub fn load_envs_into_process() -> Result<BTreeMap<String, String>> {
    EnvStore::new(EnvStore::default_path()).load_into_process()
}

/// Set a single env var in `SECRET_DIR/envs.json` and sync to process env.
pub fn save_env(key: &str, value: &str) -> Result<BTreeMap<String, String>> {
    EnvStore::new(EnvStore::default_path()).set(key, value)
}

/// Delete a single env var from `SECRET_DIR/envs.json` and restore/remove it in process env.
pub fn delete_env(key: &str) -> Result<BTreeMap<String, String>> {
    EnvStore::new(EnvStore::default_path()).delete(key)
}
