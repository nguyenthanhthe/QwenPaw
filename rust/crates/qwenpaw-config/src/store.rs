//! Atomic, `fs2`-locked configuration store matching `src/qwenpaw/config/utils.py`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fs2::FileExt;
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::envs::{PlaintextCipher, ValueCipher};
use serde_json::Value;
use uuid::Uuid;

use crate::agent_profile::{build_fallback_agent_profile_config, AgentProfileConfig};
use crate::migrations::{decrypt_config_secrets, encrypt_config_secrets, migrate_raw_config_value};
use crate::schema::{Config, LastApiConfig, LastDispatchConfig};

/// Persistent configuration store backed by atomic writes + `fs2` cross-process file locks.
#[derive(Clone)]
pub struct ConfigStore {
    working_dir: PathBuf,
    config_filename: String,
    cipher: Arc<dyn ValueCipher>,
}

impl std::fmt::Debug for ConfigStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigStore")
            .field("working_dir", &self.working_dir)
            .field("config_filename", &self.config_filename)
            .finish()
    }
}

impl ConfigStore {
    /// Create a `ConfigStore` rooted at `working_dir` using [`PlaintextCipher`].
    pub fn new(working_dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: working_dir.into(),
            config_filename: "config.json".to_string(),
            cipher: Arc::new(PlaintextCipher),
        }
    }

    /// Attach a custom [`ValueCipher`] (e.g. `qwenpaw-security`'s Fernet cipher) for at-rest secret encryption.
    pub fn with_cipher(mut self, cipher: Arc<dyn ValueCipher>) -> Self {
        self.cipher = cipher;
        self
    }

    /// Override the config filename (default `"config.json"`).
    pub fn with_config_filename(mut self, filename: impl Into<String>) -> Self {
        self.config_filename = filename.into();
        self
    }

    pub fn working_dir(&self) -> &Path {
        &self.working_dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.working_dir.join(&self.config_filename)
    }

    pub fn agent_config_path(&self, workspace_dir: &Path) -> PathBuf {
        workspace_dir.join("agent.json")
    }

    /// Parse a raw JSON value into [`Config`] after applying legacy migrations and decrypting secrets.
    pub fn parse_config_data(&self, mut raw: Value) -> Result<Config> {
        migrate_raw_config_value(&mut raw);
        decrypt_config_secrets(&mut raw, self.cipher.as_ref())?;
        serde_json::from_value(raw).map_err(QwenPawError::from)
    }

    /// Load `config.json`, returning [`Config::default()`] when the file does not exist yet.
    pub fn load_config(&self) -> Result<Config> {
        let path = self.config_path();
        with_file_lock(&path, || self.load_config_unlocked(&path))
    }

    /// Atomically persist `config` to `config.json` (encrypting secret fields via the configured cipher).
    pub fn save_config(&self, config: &Config) -> Result<()> {
        let path = self.config_path();
        with_file_lock(&path, || self.save_config_unlocked(&path, config))
    }

    /// Atomically load -> mutate -> save `config.json` under an exclusive cross-process lock.
    pub fn mutate_config<T, F>(&self, mutator: F) -> Result<T>
    where
        F: FnOnce(&mut Config) -> Result<T>,
    {
        let path = self.config_path();
        with_file_lock(&path, || {
            let mut cfg = self.load_config_unlocked(&path)?;
            let out = mutator(&mut cfg)?;
            self.save_config_unlocked(&path, &cfg)?;
            Ok(out)
        })
    }

    /// Load an agent's `agent.json` from `workspace_dir`, falling back to a default profile if absent.
    pub fn load_agent_config(
        &self,
        agent_id: &str,
        workspace_dir: &Path,
    ) -> Result<AgentProfileConfig> {
        let path = self.agent_config_path(workspace_dir);
        with_file_lock(&path, || {
            self.load_agent_config_unlocked(agent_id, workspace_dir, &path)
        })
    }

    /// Atomically persist `agent.json` inside `workspace_dir`.
    pub fn save_agent_config(
        &self,
        workspace_dir: &Path,
        profile: &AgentProfileConfig,
    ) -> Result<()> {
        let path = self.agent_config_path(workspace_dir);
        with_file_lock(&path, || self.save_agent_config_unlocked(&path, profile))
    }

    /// Atomically load -> mutate -> save an agent's `agent.json`.
    pub fn mutate_agent_config<T, F>(
        &self,
        agent_id: &str,
        workspace_dir: &Path,
        mutator: F,
    ) -> Result<T>
    where
        F: FnOnce(&mut AgentProfileConfig) -> Result<T>,
    {
        let path = self.agent_config_path(workspace_dir);
        with_file_lock(&path, || {
            let mut profile = self.load_agent_config_unlocked(agent_id, workspace_dir, &path)?;
            let out = mutator(&mut profile)?;
            self.save_agent_config_unlocked(&path, &profile)?;
            Ok(out)
        })
    }

    /// Read the last recorded API `(host, port)` from `config.json`.
    pub fn read_last_api(&self) -> Result<Option<(String, u16)>> {
        let cfg = self.load_config()?;
        match (cfg.last_api.host, cfg.last_api.port) {
            (Some(h), Some(p)) if !h.is_empty() && p > 0 => Ok(Some((h, p))),
            _ => Ok(None),
        }
    }

    /// Persist the active server `(host, port)` into `config.last_api`.
    pub fn write_last_api(&self, host: &str, port: u16) -> Result<()> {
        self.mutate_config(|cfg| {
            cfg.last_api = LastApiConfig {
                host: Some(host.to_string()),
                port: Some(port),
            };
            Ok(())
        })
    }

    /// Read `last_dispatch` from either a specific agent profile or the global config.
    pub fn read_last_dispatch(
        &self,
        agent_workspace_dir: Option<&Path>,
        agent_id: Option<&str>,
    ) -> Result<Option<LastDispatchConfig>> {
        if let Some(ws) = agent_workspace_dir {
            let profile = self.load_agent_config(agent_id.unwrap_or("default"), ws)?;
            if profile.last_dispatch.is_some() {
                return Ok(profile.last_dispatch);
            }
        }
        Ok(self.load_config()?.last_dispatch)
    }

    /// Update `last_dispatch` atomically in either the agent profile or global config.
    pub fn update_last_dispatch(
        &self,
        channel: &str,
        user_id: &str,
        session_id: &str,
        agent_workspace_dir: Option<&Path>,
        agent_id: Option<&str>,
    ) -> Result<()> {
        let target = LastDispatchConfig {
            channel: channel.to_string(),
            user_id: user_id.to_string(),
            session_id: session_id.to_string(),
        };
        if let Some(ws) = agent_workspace_dir {
            self.mutate_agent_config(agent_id.unwrap_or("default"), ws, |profile| {
                profile.last_dispatch = Some(target.clone());
                Ok(())
            })?;
        }
        self.mutate_config(|cfg| {
            cfg.last_dispatch = Some(target);
            Ok(())
        })
    }

    fn load_config_unlocked(&self, path: &Path) -> Result<Config> {
        if !path.exists() {
            return Ok(Config::default());
        }
        let raw_text = fs::read_to_string(path)?;
        if raw_text.trim().is_empty() {
            return Ok(Config::default());
        }
        let val: Value = serde_json::from_str(&raw_text)?;
        self.parse_config_data(val)
    }

    fn save_config_unlocked(&self, path: &Path, config: &Config) -> Result<()> {
        let mut val = serde_json::to_value(config)?;
        encrypt_config_secrets(&mut val, self.cipher.as_ref())?;
        let bytes = serde_json::to_vec_pretty(&val)?;
        write_bytes_atomic(path, &bytes)
    }

    fn load_agent_config_unlocked(
        &self,
        agent_id: &str,
        workspace_dir: &Path,
        path: &Path,
    ) -> Result<AgentProfileConfig> {
        if !path.exists() {
            return Ok(build_fallback_agent_profile_config(
                agent_id,
                &workspace_dir.to_string_lossy(),
            ));
        }
        let raw_text = fs::read_to_string(path)?;
        if raw_text.trim().is_empty() {
            return Ok(build_fallback_agent_profile_config(
                agent_id,
                &workspace_dir.to_string_lossy(),
            ));
        }
        let mut val: Value = serde_json::from_str(&raw_text)?;
        migrate_raw_config_value(&mut val);
        decrypt_config_secrets(&mut val, self.cipher.as_ref())?;
        serde_json::from_value(val).map_err(QwenPawError::from)
    }

    fn save_agent_config_unlocked(&self, path: &Path, profile: &AgentProfileConfig) -> Result<()> {
        let mut val = serde_json::to_value(profile)?;
        encrypt_config_secrets(&mut val, self.cipher.as_ref())?;
        let bytes = serde_json::to_vec_pretty(&val)?;
        write_bytes_atomic(path, &bytes)
    }
}

fn sidecar_lock_path(target: &Path) -> PathBuf {
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let lock_name = format!(".{fname}.lock");
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(lock_name),
        _ => PathBuf::from(lock_name),
    }
}

fn with_file_lock<T, F>(target: &Path, f: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let lock_path = sidecar_lock_path(target);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock_exclusive()?;
    let res = f();
    let _ = file.unlock();
    res
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp_name = format!(".{fname}.{}.tmp", Uuid::new_v4().simple());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }
    Ok(())
}
