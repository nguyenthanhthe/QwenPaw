//! Workspace & shared skill-pool manager, `SKILL.md` YAML frontmatter parser,
//! zip archive installer, and pluggable skill scanning hook.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::RwLock;
use zip::ZipArchive;

/// Default routing channels matching `skill_system/models.py::ALL_SKILL_ROUTING_CHANNELS`.
pub const ALL_SKILL_ROUTING_CHANNELS: &[&str] = &[
    "console",
    "discord",
    "telegram",
    "dingtalk",
    "feishu",
    "imessage",
    "qq",
    "mattermost",
    "wecom",
    "mqtt",
];

pub const MAX_TAGS: usize = 8;
pub const MAX_TAG_LENGTH: usize = 16;
const MAX_ZIP_BYTES: usize = 200 * 1024 * 1024;
const REQUIREMENTS_NAMESPACES: &[&str] = &["openclaw", "qwenpaw", "clawdbot"];

/// System-managed requirements declared by a skill (`SkillRequirements`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillRequirements {
    #[serde(default)]
    pub require_bins: Vec<String>,
    #[serde(default)]
    pub require_envs: Vec<String>,
    #[serde(default)]
    pub require_mcps: Vec<String>,
}

/// Workspace or hub skill details (`SkillInfo`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillInfo {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version_text: String,
    #[serde(default)]
    pub installation_origin: Option<BTreeMap<String, Value>>,
    pub content: String,
    pub source: String,
    #[serde(default)]
    pub references: BTreeMap<String, Value>,
    #[serde(default)]
    pub scripts: BTreeMap<String, Value>,
    #[serde(default)]
    pub emoji: String,
}

/// API-facing skill specification matching `/api/skills` (`SkillSpec`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version_text: String,
    pub source: String,
    #[serde(default)]
    pub installation_origin: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub emoji: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub preload: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub requirements: SkillRequirements,
    #[serde(default)]
    pub last_updated: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}

/// Parsed YAML frontmatter from a `SKILL.md` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SkillFrontmatter {
    pub name: Option<String>,
    pub description: String,
    pub version_text: String,
    pub emoji: String,
    pub tags: Vec<String>,
    pub channels: Vec<String>,
    pub preload: bool,
    pub requirements: SkillRequirements,
    pub raw_metadata: BTreeMap<String, Value>,
}

/// Persisted manifest entry in `skill.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillManifestEntry {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub preload: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub installation_origin: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub last_updated: Option<DateTime<Utc>>,
}

impl Default for SkillManifestEntry {
    fn default() -> Self {
        Self {
            enabled: true,
            channels: Vec::new(),
            preload: false,
            tags: Vec::new(),
            source: "workspace".to_string(),
            installation_origin: None,
            last_updated: Some(Utc::now()),
        }
    }
}

/// Manifest persisted at `<workspace>/skill.json` or `<pool>/skill.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SkillManifest {
    #[serde(default = "default_manifest_version")]
    pub version: u32,
    #[serde(default)]
    pub skills: BTreeMap<String, SkillManifestEntry>,
}

fn default_manifest_version() -> u32 {
    1
}

/// Outcome returned by a [`SkillScanHook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillScanVerdict {
    pub allowed: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub blocked_reason: Option<String>,
}

impl SkillScanVerdict {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            warnings: Vec::new(),
            blocked_reason: None,
        }
    }

    pub fn block(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            warnings: Vec::new(),
            blocked_reason: Some(reason.into()),
        }
    }
}

/// Pluggable security scanner hook invoked before committing installed skills.
#[async_trait]
pub trait SkillScanHook: Send + Sync {
    async fn scan_dir(&self, skill_name: &str, skill_dir: &Path) -> Result<SkillScanVerdict>;
}

/// Default pass-through scan hook when `qwenpaw-security::SkillScanner` is not wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllSkillScanHook;

#[async_trait]
impl SkillScanHook for AllowAllSkillScanHook {
    async fn scan_dir(&self, _skill_name: &str, _skill_dir: &Path) -> Result<SkillScanVerdict> {
        Ok(SkillScanVerdict::allow())
    }
}

fn is_frontmatter_delimiter_line(line: &str) -> bool {
    let trimmed = line.trim_end_matches([' ', '\t']);
    trimmed.len() >= 3 && trimmed.bytes().all(|b| b == b'-')
}

/// Parse a `SKILL.md` file with optional YAML frontmatter (`--- ... ---`).
pub fn parse_skill_md(raw: &str) -> Result<(SkillFrontmatter, String)> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let normalized = text.replace("\r\n", "\n");
    let Some((first_line, rest)) = normalized.split_once('\n') else {
        return Ok((SkillFrontmatter::default(), normalized));
    };
    if !is_frontmatter_delimiter_line(first_line) {
        return Ok((SkillFrontmatter::default(), normalized));
    }

    let mut closing_span: Option<(usize, usize)> = None;
    let mut offset = 0usize;
    for segment in rest.split('\n') {
        let end = offset + segment.len();
        if is_frontmatter_delimiter_line(segment) {
            closing_span = Some((offset, end));
            break;
        }
        offset = end + 1;
    }
    let Some((close_start, close_end)) = closing_span else {
        return Ok((SkillFrontmatter::default(), normalized));
    };

    let yaml_block = &rest[..close_start];
    let after_delim = if close_end < rest.len() {
        &rest[close_end + 1..]
    } else {
        ""
    };
    let body = after_delim.trim_start_matches('\n').to_string();

    if yaml_block.trim().is_empty() {
        return Ok((SkillFrontmatter::default(), body));
    }

    let yaml_val: Value = serde_yaml::from_str(yaml_block)
        .map_err(|e| QwenPawError::Skills(format!("invalid SKILL.md YAML frontmatter: {e}")))?;
    let Some(obj) = yaml_val.as_object() else {
        return Ok((SkillFrontmatter::default(), body));
    };

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    let meta_obj = obj.get("metadata").and_then(Value::as_object);
    let version_text = obj
        .get("version")
        .or_else(|| meta_obj.and_then(|m| m.get("builtin_skill_version")))
        .or_else(|| meta_obj.and_then(|m| m.get("version")))
        .and_then(json_scalar_to_string)
        .unwrap_or_default();

    let mut emoji = obj
        .get("emoji")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut requirements = SkillRequirements::default();
    if let Some(m) = meta_obj {
        for ns in REQUIREMENTS_NAMESPACES {
            if let Some(ns_obj) = m.get(*ns).and_then(Value::as_object) {
                if emoji.is_empty() {
                    if let Some(e) = ns_obj.get("emoji").and_then(Value::as_str) {
                        emoji = e.trim().to_string();
                    }
                }
                if let Some(req_obj) = ns_obj.get("requires").and_then(Value::as_object) {
                    merge_str_list(&mut requirements.require_bins, req_obj.get("bins"));
                    merge_str_list(&mut requirements.require_bins, req_obj.get("require_bins"));
                    merge_str_list(&mut requirements.require_envs, req_obj.get("env"));
                    merge_str_list(&mut requirements.require_envs, req_obj.get("require_envs"));
                    merge_str_list(&mut requirements.require_mcps, req_obj.get("mcps"));
                    merge_str_list(&mut requirements.require_mcps, req_obj.get("require_mcps"));
                }
            }
        }
    }

    let tags = normalize_tags(extract_str_list(obj.get("tags")));
    let channels = extract_str_list(obj.get("channels"));
    let preload = obj.get("preload").and_then(Value::as_bool).unwrap_or(false);
    let raw_metadata = obj
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<BTreeMap<_, _>>();

    Ok((
        SkillFrontmatter {
            name,
            description,
            version_text,
            emoji,
            tags,
            channels,
            preload,
            requirements,
            raw_metadata,
        },
        body,
    ))
}

fn json_scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn extract_str_list(v: Option<&Value>) -> Vec<String> {
    let Some(arr) = v.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Value::as_str)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn merge_str_list(target: &mut Vec<String>, v: Option<&Value>) {
    for item in extract_str_list(v) {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

fn normalize_tags(raw: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for tag in raw {
        let trimmed: String = tag.trim().chars().take(MAX_TAG_LENGTH).collect();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
            if out.len() >= MAX_TAGS {
                break;
            }
        }
    }
    out
}

fn validate_skill_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return Err(QwenPawError::Skills(format!(
            "invalid skill name: {name:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Workspace and shared-pool skill manager.
pub struct SkillManager {
    workspace_dir: PathBuf,
    pool_dir: PathBuf,
    extra_dirs: Vec<PathBuf>,
    scan_hook: Arc<dyn SkillScanHook>,
    cache: RwLock<BTreeMap<String, (SkillSpec, SkillInfo)>>,
}

impl std::fmt::Debug for SkillManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SkillManager")
            .field("workspace_dir", &self.workspace_dir)
            .field("pool_dir", &self.pool_dir)
            .finish()
    }
}

impl SkillManager {
    pub fn new(workspace_dir: PathBuf, pool_dir: PathBuf) -> Self {
        Self {
            workspace_dir,
            pool_dir,
            extra_dirs: Vec::new(),
            scan_hook: Arc::new(AllowAllSkillScanHook),
            cache: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn with_scan_hook(mut self, hook: Arc<dyn SkillScanHook>) -> Self {
        self.scan_hook = hook;
        self
    }

    pub fn with_extra_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.extra_dirs = dirs;
        self
    }

    pub fn workspace_skills_dir(&self) -> PathBuf {
        self.workspace_dir.join("skills")
    }

    pub fn workspace_manifest_path(&self) -> PathBuf {
        self.workspace_dir.join("skill.json")
    }

    pub fn pool_manifest_path(&self) -> PathBuf {
        self.pool_dir.join("skill.json")
    }

    /// Rescan workspace skills (and extra read-only skill dirs) and refresh cache.
    pub async fn refresh(&self) -> Result<Vec<SkillSpec>> {
        let manifest = load_manifest(&self.workspace_manifest_path());
        let mut entries = BTreeMap::new();

        let ws_skills = self.workspace_skills_dir();
        if ws_skills.is_dir() {
            scan_skill_root(&ws_skills, "workspace", &manifest, &mut entries)?;
        }
        for extra in &self.extra_dirs {
            if extra.is_dir() {
                scan_skill_root(extra, "extra", &manifest, &mut entries)?;
            }
        }

        let specs: Vec<SkillSpec> = entries.values().map(|(s, _)| s.clone()).collect();
        *self.cache.write().await = entries;
        Ok(specs)
    }

    /// List all workspace skills.
    pub async fn list_skills(&self) -> Result<Vec<SkillSpec>> {
        self.refresh().await
    }

    /// Retrieve full [`SkillInfo`] (including `SKILL.md` content, references, scripts).
    pub async fn get_skill(&self, name: &str) -> Result<Option<SkillInfo>> {
        let valid = validate_skill_name(name)?;
        self.refresh().await?;
        Ok(self
            .cache
            .read()
            .await
            .get(&valid)
            .map(|(_, info)| info.clone()))
    }

    /// Return all enabled workspace skills with full content for prompt assembly.
    pub async fn enabled_skill_prompts(&self) -> Result<Vec<SkillInfo>> {
        self.refresh().await?;
        Ok(self
            .cache
            .read()
            .await
            .values()
            .filter(|(spec, _)| spec.enabled)
            .map(|(_, info)| info.clone())
            .collect())
    }

    /// Enable a workspace skill in `skill.json`.
    pub async fn enable_skill(&self, name: &str) -> Result<SkillSpec> {
        self.set_enabled(name, true).await
    }

    /// Disable a workspace skill in `skill.json`.
    pub async fn disable_skill(&self, name: &str) -> Result<SkillSpec> {
        self.set_enabled(name, false).await
    }

    async fn set_enabled(&self, name: &str, enabled: bool) -> Result<SkillSpec> {
        let valid = validate_skill_name(name)?;
        self.refresh().await?;
        if !self.cache.read().await.contains_key(&valid) {
            return Err(QwenPawError::Skills(format!("skill not found: {valid}")));
        }
        let mut manifest = load_manifest(&self.workspace_manifest_path());
        let entry = manifest.skills.entry(valid.clone()).or_default();
        entry.enabled = enabled;
        entry.last_updated = Some(Utc::now());
        save_manifest(&self.workspace_manifest_path(), &manifest)?;
        self.refresh().await?;
        self.cache
            .read()
            .await
            .get(&valid)
            .map(|(s, _)| s.clone())
            .ok_or_else(|| QwenPawError::Skills(format!("skill disappeared: {valid}")))
    }

    /// Update channels, preload flag, and tags for a workspace skill.
    pub async fn set_skill_metadata(
        &self,
        name: &str,
        channels: Option<Vec<String>>,
        preload: Option<bool>,
        tags: Option<Vec<String>>,
    ) -> Result<SkillSpec> {
        let valid = validate_skill_name(name)?;
        self.refresh().await?;
        if !self.cache.read().await.contains_key(&valid) {
            return Err(QwenPawError::Skills(format!("skill not found: {valid}")));
        }
        let mut manifest = load_manifest(&self.workspace_manifest_path());
        let entry = manifest.skills.entry(valid.clone()).or_default();
        if let Some(ch) = channels {
            entry.channels = ch;
        }
        if let Some(pl) = preload {
            entry.preload = pl;
        }
        if let Some(t) = tags {
            entry.tags = normalize_tags(t);
        }
        entry.last_updated = Some(Utc::now());
        save_manifest(&self.workspace_manifest_path(), &manifest)?;
        self.refresh().await?;
        self.cache
            .read()
            .await
            .get(&valid)
            .map(|(s, _)| s.clone())
            .ok_or_else(|| QwenPawError::Skills(format!("skill disappeared: {valid}")))
    }

    /// List skills stored in the shared local skill pool.
    pub async fn pool_list(&self) -> Result<Vec<SkillSpec>> {
        let manifest = load_manifest(&self.pool_manifest_path());
        let mut entries = BTreeMap::new();
        if self.pool_dir.is_dir() {
            scan_skill_root(&self.pool_dir, "pool", &manifest, &mut entries)?;
        }
        Ok(entries.into_values().map(|(s, _)| s).collect())
    }

    /// Run the configured [`SkillScanHook`] on an installed workspace skill.
    pub async fn scan_skill(&self, name: &str) -> Result<SkillScanVerdict> {
        let valid = validate_skill_name(name)?;
        let skill_dir = self.workspace_skills_dir().join(&valid);
        if !skill_dir.is_dir() {
            return Err(QwenPawError::Skills(format!("skill not found: {valid}")));
        }
        self.scan_hook.scan_dir(&valid, &skill_dir).await
    }

    /// Install a skill directory into the workspace skills directory after scanning.
    pub async fn install_from_dir(
        &self,
        src_dir: &Path,
        name_override: Option<&str>,
        enable: bool,
        overwrite: bool,
    ) -> Result<SkillSpec> {
        self.install_dir_into(
            src_dir,
            &self.workspace_skills_dir(),
            &self.workspace_manifest_path(),
            "workspace",
            name_override,
            enable,
            overwrite,
        )
        .await
    }

    /// Import a skill directory into the shared local skill pool after scanning.
    pub async fn pool_import_from_dir(
        &self,
        src_dir: &Path,
        name_override: Option<&str>,
        overwrite: bool,
    ) -> Result<SkillSpec> {
        self.install_dir_into(
            src_dir,
            &self.pool_dir,
            &self.pool_manifest_path(),
            "pool",
            name_override,
            true,
            overwrite,
        )
        .await
    }

    /// Install a skill from an in-memory `.zip` archive (with zip-slip protection & scan hook).
    pub async fn install_from_zip(
        &self,
        zip_bytes: &[u8],
        name_override: Option<&str>,
        enable: bool,
        overwrite: bool,
    ) -> Result<SkillSpec> {
        if zip_bytes.len() > MAX_ZIP_BYTES {
            return Err(QwenPawError::Skills(format!(
                "skill archive exceeds {MAX_ZIP_BYTES}-byte limit"
            )));
        }
        let stage_dir = std::env::temp_dir().join(format!(
            "qwenpaw_skill_stage_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&stage_dir)?;

        let outcome = async {
            extract_zip_safely(zip_bytes, &stage_dir)?;
            let skill_root = locate_skill_root(&stage_dir)?;
            self.install_from_dir(&skill_root, name_override, enable, overwrite)
                .await
        }
        .await;

        let _ = fs::remove_dir_all(&stage_dir);
        outcome
    }

    /// Uninstall a skill from the workspace directory and manifest.
    pub async fn uninstall(&self, name: &str) -> Result<bool> {
        let valid = validate_skill_name(name)?;
        let target = self.workspace_skills_dir().join(&valid);
        let existed = target.exists();
        if existed {
            fs::remove_dir_all(&target)?;
        }
        let mut manifest = load_manifest(&self.workspace_manifest_path());
        let removed_manifest = manifest.skills.remove(&valid).is_some();
        if removed_manifest {
            save_manifest(&self.workspace_manifest_path(), &manifest)?;
        }
        self.refresh().await?;
        Ok(existed || removed_manifest)
    }

    /// Uninstall a skill from the shared local skill pool.
    pub async fn pool_uninstall(&self, name: &str) -> Result<bool> {
        let valid = validate_skill_name(name)?;
        let target = self.pool_dir.join(&valid);
        let existed = target.exists();
        if existed {
            fs::remove_dir_all(&target)?;
        }
        let mut manifest = load_manifest(&self.pool_manifest_path());
        let removed_manifest = manifest.skills.remove(&valid).is_some();
        if removed_manifest {
            save_manifest(&self.pool_manifest_path(), &manifest)?;
        }
        Ok(existed || removed_manifest)
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_dir_into(
        &self,
        src_dir: &Path,
        dest_root: &Path,
        manifest_path: &Path,
        source_label: &str,
        name_override: Option<&str>,
        enable: bool,
        overwrite: bool,
    ) -> Result<SkillSpec> {
        let skill_md = src_dir.join("SKILL.md");
        if !skill_md.is_file() {
            return Err(QwenPawError::Skills(format!(
                "skill directory missing SKILL.md: {}",
                src_dir.display()
            )));
        }
        let raw_md = fs::read_to_string(&skill_md)?;
        let (fm, _) = parse_skill_md(&raw_md)?;

        let fallback_name = src_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("skill");
        let chosen_name = name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(fm.name.as_deref())
            .unwrap_or(fallback_name);
        let skill_name = validate_skill_name(chosen_name)?;

        let verdict = self.scan_hook.scan_dir(&skill_name, src_dir).await?;
        if !verdict.allowed {
            return Err(QwenPawError::SkillScan(
                verdict
                    .blocked_reason
                    .unwrap_or_else(|| format!("skill '{skill_name}' blocked by security scanner")),
            ));
        }

        fs::create_dir_all(dest_root)?;
        let dest_dir = dest_root.join(&skill_name);
        if dest_dir.exists() {
            if !overwrite {
                return Err(QwenPawError::SkillConflict(format!(
                    "skill '{skill_name}' already exists"
                )));
            }
            fs::remove_dir_all(&dest_dir)?;
        }
        copy_dir_recursive(src_dir, &dest_dir)?;

        let mut manifest = load_manifest(manifest_path);
        manifest.skills.insert(
            skill_name.clone(),
            SkillManifestEntry {
                enabled: enable,
                channels: fm.channels.clone(),
                preload: fm.preload,
                tags: fm.tags.clone(),
                source: source_label.to_string(),
                installation_origin: None,
                last_updated: Some(Utc::now()),
            },
        );
        save_manifest(manifest_path, &manifest)?;

        let (spec, _) = read_skill_dir(&dest_dir, &skill_name, source_label, &manifest)?;
        if source_label == "workspace" {
            self.refresh().await?;
        }
        Ok(spec)
    }
}

fn load_manifest(path: &Path) -> SkillManifest {
    let Ok(content) = fs::read_to_string(path) else {
        return SkillManifest::default();
    };
    serde_json::from_str(&content).unwrap_or_default()
}

fn save_manifest(path: &Path, manifest: &SkillManifest) -> Result<()> {
    write_json_atomic(path, manifest, Some(0o644))
}

fn scan_skill_root(
    root: &Path,
    source: &str,
    manifest: &SkillManifest,
    out: &mut BTreeMap<String, (SkillSpec, SkillInfo)>,
) -> Result<()> {
    let entries = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !path.join("SKILL.md").is_file() {
            continue;
        }
        if out.contains_key(name) {
            continue;
        }
        if let Ok(loaded) = read_skill_dir(&path, name, source, manifest) {
            out.insert(name.to_string(), loaded);
        }
    }
    Ok(())
}

fn read_skill_dir(
    dir: &Path,
    name: &str,
    default_source: &str,
    manifest: &SkillManifest,
) -> Result<(SkillSpec, SkillInfo)> {
    let content = fs::read_to_string(dir.join("SKILL.md"))?;
    let (fm, _) = parse_skill_md(&content)?;
    let entry = manifest.skills.get(name);

    let references = collect_subdir_tree(&dir.join("references"));
    let scripts = collect_subdir_tree(&dir.join("scripts"));
    let source = entry
        .map(|e| e.source.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_source.to_string());
    let installation_origin = entry.and_then(|e| e.installation_origin.clone());

    let spec = SkillSpec {
        name: name.to_string(),
        description: fm.description.clone(),
        version_text: fm.version_text.clone(),
        source: source.clone(),
        installation_origin: installation_origin.clone(),
        emoji: fm.emoji.clone(),
        enabled: entry.is_none_or(|e| e.enabled),
        channels: entry
            .map(|e| e.channels.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or(fm.channels),
        preload: entry.map_or(fm.preload, |e| e.preload),
        tags: entry
            .map(|e| e.tags.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or(fm.tags),
        requirements: fm.requirements,
        last_updated: entry.and_then(|e| e.last_updated),
    };
    let info = SkillInfo {
        name: name.to_string(),
        description: fm.description,
        version_text: fm.version_text,
        installation_origin,
        content,
        source,
        references,
        scripts,
        emoji: fm.emoji,
    };
    Ok((spec, info))
}

fn collect_subdir_tree(dir: &Path) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name == "__pycache__" {
            continue;
        }
        if path.is_dir() {
            let sub = collect_subdir_tree(&path);
            let obj: Map<String, Value> = sub.into_iter().collect();
            out.insert(name.to_string(), Value::Object(obj));
        } else if path.is_file() {
            let text = fs::read_to_string(&path).unwrap_or_default();
            out.insert(name.to_string(), Value::String(text));
        }
    }
    out
}

fn extract_zip_safely(zip_bytes: &[u8], dest: &Path) -> Result<()> {
    let reader = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| QwenPawError::Skills(format!("invalid skill zip archive: {e}")))?;

    let mut total_unpacked: usize = 0;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| QwenPawError::Skills(format!("failed reading zip entry: {e}")))?;
        let Some(rel_path) = entry.enclosed_name() else {
            return Err(QwenPawError::Skills(format!(
                "zip entry contains unsafe path traversal: {}",
                entry.name()
            )));
        };
        if rel_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(QwenPawError::Skills(format!(
                "zip entry escapes staging root: {}",
                entry.name()
            )));
        }
        let target = dest.join(&rel_path);
        if entry.is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| QwenPawError::Skills(format!("zip extract read failed: {e}")))?;
            total_unpacked = total_unpacked.saturating_add(buf.len());
            if total_unpacked > MAX_ZIP_BYTES {
                return Err(QwenPawError::Skills(
                    "unpacked skill zip exceeds safety size limit".into(),
                ));
            }
            fs::write(&target, &buf)?;
        }
    }
    Ok(())
}

fn locate_skill_root(stage_dir: &Path) -> Result<PathBuf> {
    if stage_dir.join("SKILL.md").is_file() {
        return Ok(stage_dir.to_path_buf());
    }
    let dirs: Vec<PathBuf> = fs::read_dir(stage_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n != "__MACOSX")
        })
        .collect();
    if dirs.len() == 1 && dirs[0].join("SKILL.md").is_file() {
        return Ok(dirs[0].clone());
    }
    Err(QwenPawError::Skills(
        "skill archive must contain SKILL.md at root or inside a single top-level folder".into(),
    ))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else if path.is_file() {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}
