//! Plugin manifest (`plugin.json`) loader, validator, and lifecycle registry.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Entrypoint paths declared in `plugin.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEntrySpec {
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default)]
    pub frontend: Option<String>,
}

/// SDK version & declared capability list in `plugin.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSdkSpec {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Extension point declaration in `plugin.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginExtensionPoint {
    pub point: String,
    pub id: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// CLI command/group declaration in `plugin.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginCliDecl {
    pub id: String,
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub help: String,
}

/// Deserialized `plugin.json` manifest matching `src/qwenpaw/plugins/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub entry: PluginEntrySpec,
    #[serde(default)]
    pub sdk: PluginSdkSpec,
    #[serde(default)]
    pub extensions: Vec<PluginExtensionPoint>,
    #[serde(default)]
    pub cli: Vec<PluginCliDecl>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Lifecycle state of one discovered plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginStatus {
    Installed,
    Enabled,
    Disabled,
    Error,
}

/// Summary and metadata for one plugin managed by [`PluginRegistry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub path: PathBuf,
    pub status: PluginStatus,
    pub enabled: bool,
    pub manifest: PluginManifest,
    #[serde(default)]
    pub config: BTreeMap<String, Value>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Structured validation result for `qwenpaw plugins validate <path>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginValidationReport {
    pub valid: bool,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub manifest: Option<PluginManifest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedPluginState {
    #[serde(default)]
    enabled: BTreeMap<String, bool>,
    #[serde(default)]
    configs: BTreeMap<String, BTreeMap<String, Value>>,
}

/// Registry for discovering, validating, enabling/disabling, and configuring plugins.
#[derive(Debug, Default)]
pub struct PluginRegistry {
    state_path: Option<PathBuf>,
    plugins: BTreeMap<String, PluginInfo>,
    state: PersistedPluginState,
}

impl PluginRegistry {
    pub fn new(state_path: Option<PathBuf>) -> Self {
        let state = state_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<PersistedPluginState>(&s).ok())
            .unwrap_or_default();
        Self {
            state_path,
            plugins: BTreeMap::new(),
            state,
        }
    }

    /// Validate a plugin directory and its `plugin.json` manifest without mutating state.
    pub fn validate_dir(dir: &Path) -> PluginValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if !dir.is_dir() {
            errors.push(format!("plugin path is not a directory: {}", dir.display()));
            return PluginValidationReport {
                valid: false,
                errors,
                warnings,
                manifest: None,
            };
        }

        let manifest_path = dir.join("plugin.json");
        let raw = match fs::read_to_string(&manifest_path) {
            Ok(text) => text,
            Err(e) => {
                errors.push(format!("missing or unreadable plugin.json: {e}"));
                return PluginValidationReport {
                    valid: false,
                    errors,
                    warnings,
                    manifest: None,
                };
            }
        };

        let manifest: PluginManifest = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("invalid plugin.json schema: {e}"));
                return PluginValidationReport {
                    valid: false,
                    errors,
                    warnings,
                    manifest: None,
                };
            }
        };

        if !is_valid_plugin_id(&manifest.id) {
            errors.push(format!(
                "invalid plugin id {:?}: must match ^[a-z0-9][a-z0-9._-]*$",
                manifest.id
            ));
        }
        if manifest.name.trim().is_empty() {
            errors.push("plugin manifest 'name' must not be empty".to_string());
        }
        if manifest.version.trim().is_empty() {
            errors.push("plugin manifest 'version' must not be empty".to_string());
        }
        if let Some(ref backend) = manifest.entry.backend {
            check_entry_path(dir, backend, "entry.backend", &mut errors);
        }
        if let Some(ref frontend) = manifest.entry.frontend {
            check_entry_path(dir, frontend, "entry.frontend", &mut errors);
        }
        if manifest.sdk.version.trim().is_empty() {
            warnings.push("manifest omits sdk.version".to_string());
        }

        PluginValidationReport {
            valid: errors.is_empty(),
            errors,
            warnings,
            manifest: Some(manifest),
        }
    }

    /// Discover plugins from one or more root directories containing `<plugin>/plugin.json`.
    pub fn discover(&mut self, plugin_dirs: &[PathBuf]) -> Result<Vec<PluginInfo>> {
        for root in plugin_dirs {
            let Ok(rd) = fs::read_dir(root) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if !path.is_dir() || !path.join("plugin.json").is_file() {
                    continue;
                }
                let report = Self::validate_dir(&path);
                let Some(manifest) = report.manifest else {
                    continue;
                };
                let enabled = self
                    .state
                    .enabled
                    .get(&manifest.id)
                    .copied()
                    .unwrap_or(true);
                let config = self
                    .state
                    .configs
                    .get(&manifest.id)
                    .cloned()
                    .unwrap_or_default();
                let status = if !report.valid {
                    PluginStatus::Error
                } else if enabled {
                    PluginStatus::Enabled
                } else {
                    PluginStatus::Disabled
                };
                let error = if report.valid {
                    None
                } else {
                    Some(report.errors.join("; "))
                };
                let info = PluginInfo {
                    id: manifest.id.clone(),
                    name: manifest.name.clone(),
                    version: manifest.version.clone(),
                    description: manifest.description.clone(),
                    path,
                    status,
                    enabled: enabled && report.valid,
                    manifest,
                    config,
                    error,
                };
                self.plugins.insert(info.id.clone(), info);
            }
        }
        Ok(self.list())
    }

    pub fn list(&self) -> Vec<PluginInfo> {
        self.plugins.values().cloned().collect()
    }

    pub fn get(&self, plugin_id: &str) -> Option<&PluginInfo> {
        self.plugins.get(plugin_id)
    }

    pub fn enable(&mut self, plugin_id: &str) -> Result<PluginInfo> {
        self.set_enabled(plugin_id, true)
    }

    pub fn disable(&mut self, plugin_id: &str) -> Result<PluginInfo> {
        self.set_enabled(plugin_id, false)
    }

    fn set_enabled(&mut self, plugin_id: &str, enabled: bool) -> Result<PluginInfo> {
        let info = self
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| QwenPawError::Config(format!("plugin not found: {plugin_id}")))?;
        if enabled && info.error.is_some() {
            return Err(QwenPawError::Config(format!(
                "cannot enable invalid plugin '{plugin_id}': {}",
                info.error.as_deref().unwrap_or("")
            )));
        }
        info.enabled = enabled;
        info.status = if enabled {
            PluginStatus::Enabled
        } else {
            PluginStatus::Disabled
        };
        let cloned = info.clone();
        self.state.enabled.insert(plugin_id.to_string(), enabled);
        self.persist_state()?;
        Ok(cloned)
    }

    pub fn get_config(&self, plugin_id: &str) -> Result<BTreeMap<String, Value>> {
        self.plugins
            .get(plugin_id)
            .map(|p| p.config.clone())
            .ok_or_else(|| QwenPawError::Config(format!("plugin not found: {plugin_id}")))
    }

    pub fn update_config(
        &mut self,
        plugin_id: &str,
        config: BTreeMap<String, Value>,
    ) -> Result<BTreeMap<String, Value>> {
        let info = self
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| QwenPawError::Config(format!("plugin not found: {plugin_id}")))?;
        info.config = config.clone();
        self.state
            .configs
            .insert(plugin_id.to_string(), config.clone());
        self.persist_state()?;
        Ok(config)
    }

    /// Install a validated plugin directory into `dest_root/<plugin_id>`.
    pub fn install_from_dir(
        &mut self,
        src_dir: &Path,
        dest_root: &Path,
        force: bool,
    ) -> Result<PluginInfo> {
        let report = Self::validate_dir(src_dir);
        if !report.valid {
            return Err(QwenPawError::Config(format!(
                "plugin validation failed: {}",
                report.errors.join("; ")
            )));
        }
        let manifest = report
            .manifest
            .ok_or_else(|| QwenPawError::Config("missing plugin manifest".into()))?;
        fs::create_dir_all(dest_root)?;
        let dest = dest_root.join(&manifest.id);
        if dest.exists() {
            if !force {
                return Err(QwenPawError::Config(format!(
                    "plugin '{}' already installed; pass force=true to replace",
                    manifest.id
                )));
            }
            fs::remove_dir_all(&dest)?;
        }
        copy_plugin_dir(src_dir, &dest)?;
        self.discover(&[dest_root.to_path_buf()])?;
        self.plugins.get(&manifest.id).cloned().ok_or_else(|| {
            QwenPawError::Config("installed plugin not found after discovery".into())
        })
    }

    /// Uninstall a plugin from disk and registry.
    pub fn uninstall(&mut self, plugin_id: &str) -> Result<bool> {
        let Some(info) = self.plugins.remove(plugin_id) else {
            return Ok(false);
        };
        if info.path.exists() {
            fs::remove_dir_all(&info.path)?;
        }
        self.state.enabled.remove(plugin_id);
        self.state.configs.remove(plugin_id);
        self.persist_state()?;
        Ok(true)
    }

    fn persist_state(&self) -> Result<()> {
        if let Some(ref path) = self.state_path {
            write_json_atomic(path, &self.state, Some(0o644))?;
        }
        Ok(())
    }
}

fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_entry_path(root: &Path, rel: &str, field: &str, errors: &mut Vec<String>) {
    let p = Path::new(rel);
    if p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        errors.push(format!("{field} contains unsafe path: {rel:?}"));
        return;
    }
    if !root.join(p).is_file() {
        errors.push(format!("{field} file not found: {rel}"));
    }
}

fn copy_plugin_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_plugin_dir(&path, &target)?;
        } else if path.is_file() {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}
