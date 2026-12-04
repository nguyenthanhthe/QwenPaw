//! Organisational scan policy for the skill scanner.
//!
//! Mirrors `src/qwenpaw/security/skill_scanner/scan_policy.py` with the built-in
//! `default_policy.yaml` embedded at compile time.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml::Value as YamlValue;

/// Embedded built-in `default_policy.yaml`.
pub const DEFAULT_POLICY_YAML: &str = include_str!("data/default_policy.yaml");

const MAX_PATTERN_LENGTH: usize = 1000;

/// Controls which dotfiles/dotdirs are treated as benign.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenFilePolicy {
    #[serde(default)]
    pub benign_dotfiles: BTreeSet<String>,
    #[serde(default)]
    pub benign_dotdirs: BTreeSet<String>,
}

/// Controls which rule sets fire on which file categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScopingPolicy {
    #[serde(default)]
    pub skillmd_and_scripts_only: BTreeSet<String>,
    #[serde(default)]
    pub skip_in_docs: BTreeSet<String>,
    #[serde(default)]
    pub code_only: BTreeSet<String>,
    #[serde(default)]
    pub doc_path_indicators: BTreeSet<String>,
    #[serde(default)]
    pub doc_filename_patterns: Vec<String>,
    #[serde(default = "default_true")]
    pub dedupe_duplicate_findings: bool,
}

impl Default for RuleScopingPolicy {
    fn default() -> Self {
        Self {
            skillmd_and_scripts_only: BTreeSet::new(),
            skip_in_docs: BTreeSet::new(),
            code_only: BTreeSet::new(),
            doc_path_indicators: BTreeSet::new(),
            doc_filename_patterns: Vec::new(),
            dedupe_duplicate_findings: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Controls which well-known test credentials are auto-suppressed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialPolicy {
    #[serde(default)]
    pub known_test_values: BTreeSet<String>,
    #[serde(default)]
    pub placeholder_markers: BTreeSet<String>,
}

/// Controls how file extensions are classified for analysis routing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileClassificationPolicy {
    #[serde(default)]
    pub inert_extensions: BTreeSet<String>,
    #[serde(default)]
    pub structured_extensions: BTreeSet<String>,
    #[serde(default)]
    pub archive_extensions: BTreeSet<String>,
    #[serde(default)]
    pub code_extensions: BTreeSet<String>,
}

/// Numeric thresholds for file inventory checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLimitsPolicy {
    #[serde(default = "default_max_file_count")]
    pub max_file_count: usize,
    #[serde(default = "default_max_file_size_bytes")]
    pub max_file_size_bytes: u64,
    #[serde(default = "default_max_reference_depth")]
    pub max_reference_depth: usize,
    #[serde(default = "default_max_name_length")]
    pub max_name_length: usize,
    #[serde(default = "default_max_description_length")]
    pub max_description_length: usize,
    #[serde(default = "default_min_description_length")]
    pub min_description_length: usize,
}

fn default_max_file_count() -> usize {
    100
}
fn default_max_file_size_bytes() -> u64 {
    5_242_880
}
fn default_max_reference_depth() -> usize {
    5
}
fn default_max_name_length() -> usize {
    64
}
fn default_max_description_length() -> usize {
    1024
}
fn default_min_description_length() -> usize {
    20
}

impl Default for FileLimitsPolicy {
    fn default() -> Self {
        Self {
            max_file_count: default_max_file_count(),
            max_file_size_bytes: default_max_file_size_bytes(),
            max_reference_depth: default_max_reference_depth(),
            max_name_length: default_max_name_length(),
            max_description_length: default_max_description_length(),
            min_description_length: default_min_description_length(),
        }
    }
}

/// Numeric thresholds for analysis tuning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisThresholdsPolicy {
    #[serde(default = "default_min_confidence_pct")]
    pub min_confidence_pct: u32,
    #[serde(default = "default_max_regex_pattern_length")]
    pub max_regex_pattern_length: usize,
}

fn default_min_confidence_pct() -> u32 {
    80
}
fn default_max_regex_pattern_length() -> usize {
    MAX_PATTERN_LENGTH
}

impl Default for AnalysisThresholdsPolicy {
    fn default() -> Self {
        Self {
            min_confidence_pct: default_min_confidence_pct(),
            max_regex_pattern_length: default_max_regex_pattern_length(),
        }
    }
}

/// A per-rule severity override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityOverride {
    pub rule_id: String,
    pub severity: String,
    #[serde(default)]
    pub reason: String,
}

/// Top-level organisational scan policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPolicy {
    #[serde(default = "default_policy_name")]
    pub policy_name: String,
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
    #[serde(default = "default_preset_base")]
    pub preset_base: String,
    #[serde(default)]
    pub hidden_files: HiddenFilePolicy,
    #[serde(default)]
    pub rule_scoping: RuleScopingPolicy,
    #[serde(default)]
    pub credentials: CredentialPolicy,
    #[serde(default)]
    pub file_classification: FileClassificationPolicy,
    #[serde(default)]
    pub file_limits: FileLimitsPolicy,
    #[serde(default)]
    pub analysis_thresholds: AnalysisThresholdsPolicy,
    #[serde(default)]
    pub severity_overrides: Vec<SeverityOverride>,
    #[serde(default)]
    pub disabled_rules: BTreeSet<String>,
}

fn default_policy_name() -> String {
    "default".to_string()
}
fn default_policy_version() -> String {
    "1.0".to_string()
}
fn default_preset_base() -> String {
    "balanced".to_string()
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl ScanPolicy {
    /// Load the embedded built-in `default_policy.yaml`.
    pub fn default_policy() -> Self {
        serde_yaml::from_str(DEFAULT_POLICY_YAML).unwrap_or_else(|_| Self::empty())
    }

    /// Construct a minimal empty policy without loading `default_policy.yaml`.
    pub fn empty() -> Self {
        Self {
            policy_name: default_policy_name(),
            policy_version: default_policy_version(),
            preset_base: default_preset_base(),
            hidden_files: HiddenFilePolicy::default(),
            rule_scoping: RuleScopingPolicy::default(),
            credentials: CredentialPolicy::default(),
            file_classification: FileClassificationPolicy::default(),
            file_limits: FileLimitsPolicy::default(),
            analysis_thresholds: AnalysisThresholdsPolicy::default(),
            severity_overrides: Vec::new(),
            disabled_rules: BTreeSet::new(),
        }
    }

    /// Load a named preset policy (`"balanced"`).
    pub fn from_preset(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(Self::default_policy()),
            other => Err(QwenPawError::Validation(format!(
                "Unknown preset '{other}'. Available: balanced"
            ))),
        }
    }

    pub fn preset_names() -> Vec<&'static str> {
        vec!["balanced"]
    }

    /// Load a YAML policy string merged on top of built-in defaults.
    pub fn from_yaml_str(yaml_content: &str) -> Result<Self> {
        let base: YamlValue = serde_yaml::from_str(DEFAULT_POLICY_YAML)
            .unwrap_or(YamlValue::Mapping(Default::default()));
        let overlay: YamlValue = serde_yaml::from_str(yaml_content)
            .map_err(|e| QwenPawError::Config(format!("Invalid scan policy YAML: {e}")))?;
        let merged = deep_merge_yaml(base, overlay);
        serde_yaml::from_value(merged)
            .map_err(|e| QwenPawError::Config(format!("Failed to parse scan policy: {e}")))
    }

    /// Load a YAML policy file from disk, merged on top of built-in defaults.
    pub fn from_yaml(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::from_yaml_str(&content)
    }

    /// Serialize this policy to a YAML file with the standard header comment.
    pub fn to_yaml(&self, path: &Path) -> Result<()> {
        let body = serde_yaml::to_string(self)
            .map_err(|e| QwenPawError::Config(format!("Failed to serialize scan policy: {e}")))?;
        let header = "# QwenPaw Skill Scanner – Scan Policy\n\
            # Customise this file to match your organisation's security bar.\n\
            # Only include sections you want to override; omitted sections\n\
            # will use the built-in defaults.\n\n";
        fs::write(path, format!("{header}{body}"))?;
        Ok(())
    }

    /// Return the overridden severity string for `rule_id`, if configured.
    pub fn get_severity_override(&self, rule_id: &str) -> Option<&str> {
        self.severity_overrides
            .iter()
            .find(|o| o.rule_id == rule_id)
            .map(|o| o.severity.as_str())
    }

    /// Return `true` when `rule_id` is disabled by policy.
    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.disabled_rules.contains(rule_id)
    }

    /// Check if a relative file path belongs to a documentation or example area.
    pub fn is_doc_path(&self, rel_path: &str) -> bool {
        let path = Path::new(rel_path);
        for comp in path.components() {
            if let Component::Normal(part) = comp {
                let lower = part.to_string_lossy().to_ascii_lowercase();
                if self.rule_scoping.doc_path_indicators.contains(&lower) {
                    return true;
                }
            }
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            let max_len = self.analysis_thresholds.max_regex_pattern_length;
            for pat in &self.rule_scoping.doc_filename_patterns {
                if pat.len() > max_len {
                    continue;
                }
                if let Ok(re) = Regex::new(&format!("(?i){pat}")) {
                    if re.is_match(stem) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn deep_merge_yaml(base: YamlValue, overlay: YamlValue) -> YamlValue {
    match (base, overlay) {
        (YamlValue::Mapping(mut base_map), YamlValue::Mapping(over_map)) => {
            for (k, v) in over_map {
                let merged = if let Some(existing) = base_map.remove(&k) {
                    deep_merge_yaml(existing, v)
                } else {
                    v
                };
                base_map.insert(k, merged);
            }
            YamlValue::Mapping(base_map)
        }
        (base_val, YamlValue::Null) => base_val,
        (_, over_val) => over_val,
    }
}
