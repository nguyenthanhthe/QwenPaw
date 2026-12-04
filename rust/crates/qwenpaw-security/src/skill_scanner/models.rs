//! Data models for skill security scanning.
//!
//! Mirrors `src/qwenpaw/security/skill_scanner/models.py` and blocked history
//! / whitelist records from `src/qwenpaw/security/skill_scanner/__init__.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Severity levels for skill-scanner findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Safe,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
            Self::Safe => "SAFE",
        }
    }

    pub fn is_high_or_critical(&self) -> bool {
        matches!(self, Self::Critical | Self::High)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => Ok(Self::Critical),
            "HIGH" => Ok(Self::High),
            "MEDIUM" => Ok(Self::Medium),
            "LOW" => Ok(Self::Low),
            "INFO" => Ok(Self::Info),
            "SAFE" => Ok(Self::Safe),
            other => Err(format!("Unknown Severity: {other}")),
        }
    }
}

/// Complete 17-variant threat taxonomy for skill scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    PromptInjection,
    CommandInjection,
    DataExfiltration,
    UnauthorizedToolUse,
    Obfuscation,
    HardcodedSecrets,
    SocialEngineering,
    ResourceAbuse,
    PolicyViolation,
    Malware,
    HarmfulContent,
    SkillDiscoveryAbuse,
    TransitiveTrustAbuse,
    AutonomyAbuse,
    ToolChainingAbuse,
    UnicodeSteganography,
    SupplyChainAttack,
}

impl ThreatCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PromptInjection => "prompt_injection",
            Self::CommandInjection => "command_injection",
            Self::DataExfiltration => "data_exfiltration",
            Self::UnauthorizedToolUse => "unauthorized_tool_use",
            Self::Obfuscation => "obfuscation",
            Self::HardcodedSecrets => "hardcoded_secrets",
            Self::SocialEngineering => "social_engineering",
            Self::ResourceAbuse => "resource_abuse",
            Self::PolicyViolation => "policy_violation",
            Self::Malware => "malware",
            Self::HarmfulContent => "harmful_content",
            Self::SkillDiscoveryAbuse => "skill_discovery_abuse",
            Self::TransitiveTrustAbuse => "transitive_trust_abuse",
            Self::AutonomyAbuse => "autonomy_abuse",
            Self::ToolChainingAbuse => "tool_chaining_abuse",
            Self::UnicodeSteganography => "unicode_steganography",
            Self::SupplyChainAttack => "supply_chain_attack",
        }
    }
}

impl fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Effective scanning mode (`block`, `warn`, or `off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Block,
    Warn,
    Off,
}

impl ScanMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Warn => "warn",
            Self::Off => "off",
        }
    }
}

impl FromStr for ScanMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            "off" => Ok(Self::Off),
            other => Err(format!("Unknown ScanMode: {other}")),
        }
    }
}

/// Map a file extension (with leading dot, lowercase) to its scanner file type.
pub fn file_type_for_extension(ext: &str) -> &'static str {
    match ext {
        ".md" | ".markdown" => "markdown",
        ".py" => "python",
        ".sh" | ".bash" | ".zsh" => "bash",
        ".js" => "javascript",
        ".ts" => "typescript",
        ".yaml" | ".yml" => "yaml",
        ".json" => "json",
        ".toml" => "toml",
        _ => "other",
    }
}

/// A file within a skill package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub file_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default)]
    pub size_bytes: u64,
}

impl SkillFile {
    /// Create a [`SkillFile`] from an on-disk path relative to `base_dir`.
    pub fn from_path(path: &Path, base_dir: &Path) -> Self {
        let rel = path
            .strip_prefix(base_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let file_type = file_type_for_extension(&ext).to_string();
        let size_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        Self {
            path: path.to_path_buf(),
            relative_path: rel,
            file_type,
            content: None,
            size_bytes,
        }
    }

    /// Create an in-memory [`SkillFile`] (useful for unit tests and virtual scans).
    pub fn in_memory(
        relative_path: impl Into<String>,
        file_type: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        let rel = relative_path.into();
        let body = content.into();
        let size = body.len() as u64;
        Self {
            path: PathBuf::from(&rel),
            relative_path: rel,
            file_type: file_type.into(),
            content: Some(body),
            size_bytes: size,
        }
    }

    /// Read file content from disk if not already cached in `self.content`.
    pub fn read_content(&mut self) -> &str {
        if self.content.is_none() && self.path.exists() {
            let loaded = fs::read_to_string(&self.path).unwrap_or_default();
            self.content = Some(loaded);
        }
        self.content.as_deref().unwrap_or("")
    }

    /// Read file content without mutating `self`.
    pub fn load_content(&self) -> String {
        if let Some(ref c) = self.content {
            return c.clone();
        }
        if self.path.exists() {
            fs::read_to_string(&self.path).unwrap_or_default()
        } else {
            String::new()
        }
    }

    /// Return `true` if the file is a dotfile or lives inside a hidden directory.
    pub fn is_hidden(&self) -> bool {
        Path::new(&self.relative_path)
            .components()
            .any(|comp| match comp {
                Component::Normal(s) => {
                    let text = s.to_string_lossy();
                    text.starts_with('.') && text != "."
                }
                _ => false,
            })
    }
}

/// A security issue discovered during a skill scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub category: ThreatCategory,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub file_path: Option<String>,
    pub line_number: Option<usize>,
    pub snippet: Option<String>,
    pub remediation: Option<String>,
    pub analyzer: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl Finding {
    pub fn to_dict(&self) -> Value {
        json!({
            "id": self.id,
            "rule_id": self.rule_id,
            "category": self.category.as_str(),
            "severity": self.severity.as_str(),
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "analyzer": self.analyzer,
            "metadata": self.metadata,
        })
    }
}

/// Aggregated results from scanning a single skill directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub skill_name: String,
    pub skill_directory: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub scan_duration_seconds: f64,
    #[serde(default)]
    pub analyzers_used: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyzers_failed: Vec<BTreeMap<String, String>>,
    #[serde(default = "Utc::now")]
    pub timestamp: DateTime<Utc>,
}

impl ScanResult {
    pub fn new(skill_name: impl Into<String>, skill_directory: impl Into<String>) -> Self {
        Self {
            skill_name: skill_name.into(),
            skill_directory: skill_directory.into(),
            findings: Vec::new(),
            scan_duration_seconds: 0.0,
            analyzers_used: Vec::new(),
            analyzers_failed: Vec::new(),
            timestamp: Utc::now(),
        }
    }

    /// `true` when there are no `CRITICAL` or `HIGH` findings.
    pub fn is_safe(&self) -> bool {
        !self
            .findings
            .iter()
            .any(|f| f.severity.is_high_or_critical())
    }

    /// Return the highest severity found, or `Severity::Safe`.
    pub fn max_severity(&self) -> Severity {
        if self.findings.is_empty() {
            return Severity::Safe;
        }
        const ORDER: [Severity; 5] = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ];
        for sev in ORDER {
            if self.findings.iter().any(|f| f.severity == sev) {
                return sev;
            }
        }
        Severity::Safe
    }

    pub fn get_findings_by_severity(&self, severity: Severity) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .collect()
    }

    pub fn get_findings_by_category(&self, category: ThreatCategory) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.category == category)
            .collect()
    }

    /// Serialize to a JSON dictionary matching `ScanResult.to_dict()`.
    pub fn to_dict(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("skill_name".to_string(), json!(self.skill_name));
        map.insert("skill_path".to_string(), json!(self.skill_directory));
        map.insert("is_safe".to_string(), json!(self.is_safe()));
        map.insert(
            "max_severity".to_string(),
            json!(self.max_severity().as_str()),
        );
        map.insert("findings_count".to_string(), json!(self.findings.len()));
        map.insert(
            "findings".to_string(),
            Value::Array(self.findings.iter().map(Finding::to_dict).collect()),
        );
        map.insert(
            "scan_duration_seconds".to_string(),
            json!(self.scan_duration_seconds),
        );
        map.insert("analyzers_used".to_string(), json!(self.analyzers_used));
        map.insert("timestamp".to_string(), json!(self.timestamp.to_rfc3339()));
        if !self.analyzers_failed.is_empty() {
            map.insert("analyzers_failed".to_string(), json!(self.analyzers_failed));
        }
        Value::Object(map)
    }
}

/// Whitelist entry for skipping skill scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub skill_name: String,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub added_at: String,
}

/// Condensed finding entry stored inside [`BlockedSkillRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedFindingSummary {
    pub severity: String,
    pub title: String,
    pub description: String,
    pub file_path: Option<String>,
    pub line_number: Option<usize>,
    pub rule_id: String,
}

impl From<&Finding> for BlockedFindingSummary {
    fn from(f: &Finding) -> Self {
        Self {
            severity: f.severity.as_str().to_string(),
            title: f.title.clone(),
            description: f.description.clone(),
            file_path: f.file_path.clone(),
            line_number: f.line_number,
            rule_id: f.rule_id.clone(),
        }
    }
}

/// A persisted record of a scan alert (blocked or warned).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedSkillRecord {
    pub skill_name: String,
    pub blocked_at: String,
    pub max_severity: String,
    #[serde(default)]
    pub findings: Vec<BlockedFindingSummary>,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default = "default_blocked_action")]
    pub action: String,
}

fn default_blocked_action() -> String {
    "blocked".to_string()
}
