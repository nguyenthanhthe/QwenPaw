//! Data models, approval enums, execution levels, and formatters for tool-call guarding.
//!
//! Mirrors `src/qwenpaw/security/tool_guard/models.py`, `approval.py`, and
//! `execution_level.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Memory mark attached to tool-guard denied messages across modules.
pub const TOOL_GUARD_DENIED_MARK: &str = "tool_guard_denied";

/// Severity levels for tool-guard findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GuardSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Safe,
}

impl GuardSeverity {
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

    /// Numeric priority (higher = more severe).
    pub fn rank(&self) -> u8 {
        match self {
            Self::Critical => 5,
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 2,
            Self::Info => 1,
            Self::Safe => 0,
        }
    }

    pub fn is_high_or_critical(&self) -> bool {
        matches!(self, Self::Critical | Self::High)
    }
}

impl fmt::Display for GuardSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuardSeverity {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => Ok(Self::Critical),
            "HIGH" => Ok(Self::High),
            "MEDIUM" => Ok(Self::Medium),
            "LOW" => Ok(Self::Low),
            "INFO" => Ok(Self::Info),
            "SAFE" => Ok(Self::Safe),
            other => Err(format!("Unknown GuardSeverity: {other}")),
        }
    }
}

/// Categories of threats detectable in tool parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardThreatCategory {
    CommandInjection,
    DataExfiltration,
    PathTraversal,
    SensitiveFileAccess,
    NetworkAbuse,
    CredentialExposure,
    ResourceAbuse,
    PromptInjection,
    CodeExecution,
    PrivilegeEscalation,
}

impl GuardThreatCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CommandInjection => "command_injection",
            Self::DataExfiltration => "data_exfiltration",
            Self::PathTraversal => "path_traversal",
            Self::SensitiveFileAccess => "sensitive_file_access",
            Self::NetworkAbuse => "network_abuse",
            Self::CredentialExposure => "credential_exposure",
            Self::ResourceAbuse => "resource_abuse",
            Self::PromptInjection => "prompt_injection",
            Self::CodeExecution => "code_execution",
            Self::PrivilegeEscalation => "privilege_escalation",
        }
    }
}

impl fmt::Display for GuardThreatCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuardThreatCategory {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "command_injection" => Ok(Self::CommandInjection),
            "data_exfiltration" => Ok(Self::DataExfiltration),
            "path_traversal" => Ok(Self::PathTraversal),
            "sensitive_file_access" => Ok(Self::SensitiveFileAccess),
            "network_abuse" => Ok(Self::NetworkAbuse),
            "credential_exposure" => Ok(Self::CredentialExposure),
            "resource_abuse" => Ok(Self::ResourceAbuse),
            "prompt_injection" => Ok(Self::PromptInjection),
            "code_execution" => Ok(Self::CodeExecution),
            "privilege_escalation" => Ok(Self::PrivilegeEscalation),
            other => Err(format!("Unknown GuardThreatCategory: {other}")),
        }
    }
}

/// Classification returned by `classify_destructive_command`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestructiveKind {
    Catastrophic,
    SystemPower,
}

impl DestructiveKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Catastrophic => "catastrophic",
            Self::SystemPower => "system_power",
        }
    }
}

impl fmt::Display for DestructiveKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single security finding from guarding tool parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuardFinding {
    pub id: String,
    pub rule_id: String,
    pub category: GuardThreatCategory,
    pub severity: GuardSeverity,
    pub title: String,
    pub description: String,
    pub tool_name: String,
    pub param_name: Option<String>,
    pub matched_value: Option<String>,
    pub matched_pattern: Option<String>,
    pub snippet: Option<String>,
    pub remediation: Option<String>,
    pub guardian: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

impl GuardFinding {
    /// Convert to a JSON value matching Python `GuardFinding.to_dict()`.
    pub fn to_dict(&self) -> Value {
        json!({
            "id": self.id,
            "rule_id": self.rule_id,
            "category": self.category.as_str(),
            "severity": self.severity.as_str(),
            "title": self.title,
            "description": self.description,
            "tool_name": self.tool_name,
            "param_name": self.param_name,
            "matched_value": self.matched_value,
            "matched_pattern": self.matched_pattern,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "guardian": self.guardian,
            "metadata": self.metadata,
        })
    }
}

/// Aggregated results from guarding a single tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolGuardResult {
    pub tool_name: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default)]
    pub findings: Vec<GuardFinding>,
    #[serde(default)]
    pub guard_duration_seconds: f64,
    #[serde(default)]
    pub guardians_used: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guardians_failed: Vec<BTreeMap<String, String>>,
    #[serde(default = "Utc::now")]
    pub timestamp: DateTime<Utc>,
}

impl ToolGuardResult {
    pub fn new(tool_name: impl Into<String>, params: BTreeMap<String, Value>) -> Self {
        Self {
            tool_name: tool_name.into(),
            params,
            findings: Vec::new(),
            guard_duration_seconds: 0.0,
            guardians_used: Vec::new(),
            guardians_failed: Vec::new(),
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

    /// Return the highest severity found, or `SAFE`.
    pub fn max_severity(&self) -> GuardSeverity {
        if self.findings.is_empty() {
            return GuardSeverity::Safe;
        }
        const ORDER: [GuardSeverity; 5] = [
            GuardSeverity::Critical,
            GuardSeverity::High,
            GuardSeverity::Medium,
            GuardSeverity::Low,
            GuardSeverity::Info,
        ];
        for sev in ORDER {
            if self.findings.iter().any(|f| f.severity == sev) {
                return sev;
            }
        }
        GuardSeverity::Safe
    }

    pub fn findings_count(&self) -> usize {
        self.findings.len()
    }

    pub fn get_findings_by_severity(&self, severity: GuardSeverity) -> Vec<&GuardFinding> {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .collect()
    }

    pub fn get_findings_by_category(&self, category: GuardThreatCategory) -> Vec<&GuardFinding> {
        self.findings
            .iter()
            .filter(|f| f.category == category)
            .collect()
    }

    /// Produce a serialized summary matching `ToolGuardResult.to_dict()`.
    pub fn to_dict(&self) -> Value {
        let mut safe_params = serde_json::Map::new();
        for (k, v) in &self.params {
            safe_params.insert(k.clone(), Value::String(safe_repr(v, 200)));
        }
        let mut map = serde_json::Map::new();
        map.insert("tool_name".to_string(), json!(self.tool_name));
        map.insert("params".to_string(), Value::Object(safe_params));
        map.insert("is_safe".to_string(), json!(self.is_safe()));
        map.insert(
            "max_severity".to_string(),
            json!(self.max_severity().as_str()),
        );
        map.insert("findings_count".to_string(), json!(self.findings_count()));
        map.insert(
            "findings".to_string(),
            Value::Array(self.findings.iter().map(GuardFinding::to_dict).collect()),
        );
        map.insert(
            "guard_duration_seconds".to_string(),
            json!(self.guard_duration_seconds),
        );
        map.insert("guardians_used".to_string(), json!(self.guardians_used));
        map.insert("timestamp".to_string(), json!(self.timestamp.to_rfc3339()));
        if !self.guardians_failed.is_empty() {
            map.insert("guardians_failed".to_string(), json!(self.guardians_failed));
        }
        Value::Object(map)
    }
}

fn safe_repr(value: &Value, max_len: usize) -> String {
    let s = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > max_len {
        let prefix: String = chars[..max_len].iter().collect();
        format!("{prefix}…")
    } else {
        s
    }
}

/// Possible approval outcomes for a guarded tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Denied,
    Timeout,
}

impl ApprovalDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
        }
    }
}

impl fmt::Display for ApprovalDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How widely an approved call should be remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    Exact,
    Similar,
}

impl ApprovalScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Similar => "similar",
        }
    }
}

impl fmt::Display for ApprovalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tool execution security level controlling when tools require approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolExecutionLevel {
    Strict,
    Smart,
    Jev,
    Auto,
    Off,
}

impl ToolExecutionLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Smart => "smart",
            Self::Jev => "jev",
            Self::Auto => "auto",
            Self::Off => "off",
        }
    }

    /// Parse execution level from config string, defaulting to `Auto`.
    pub fn from_config(value: Option<&str>) -> Self {
        let Some(raw) = value else {
            return Self::Auto;
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Self::Strict,
            "smart" => Self::Smart,
            "jev" => Self::Jev,
            "auto" => Self::Auto,
            "off" => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn requires_approval_for_all_tools(&self) -> bool {
        matches!(self, Self::Strict)
    }

    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Off)
    }

    pub fn is_smart_mode(&self) -> bool {
        matches!(self, Self::Smart | Self::Jev)
    }
}

impl fmt::Display for ToolExecutionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Format findings into a concise markdown summary (`approval.py::format_findings_summary`).
pub fn format_findings_summary(result: &ToolGuardResult, max_items: usize) -> String {
    if result.findings.is_empty() {
        return "No specific risk rules matched.".to_string();
    }
    let mut lines = Vec::new();
    for finding in result.findings.iter().take(max_items) {
        lines.push(format!("- [{}] {}", finding.severity, finding.description));
    }
    let processed = max_items.min(result.findings.len());
    let remaining = result.findings_count().saturating_sub(processed);
    if remaining > 0 {
        lines.push(format!("- ... and {remaining} more finding(s) omitted"));
    }
    lines.join("\n")
}

/// Format a rich markdown body for channel approval notifications.
pub fn format_channel_approval_body(result: &ToolGuardResult, max_items: usize) -> String {
    let sev = result.max_severity().as_str();
    let emoji = match result.max_severity() {
        GuardSeverity::Critical | GuardSeverity::High => "\u{1f534}",
        GuardSeverity::Medium => "\u{1f7e1}",
        GuardSeverity::Low => "\u{1f7e2}",
        GuardSeverity::Info => "\u{2139}\u{fe0f}",
        GuardSeverity::Safe => "",
    };

    let mut lines = vec![
        "\u{1f6e1}\u{fe0f} **Approval Required**".to_string(),
        String::new(),
        format!("\u{2022} **Tool**: `{}`", result.tool_name),
        format!("\u{2022} **Severity**: {emoji} {sev}"),
        format!("\u{2022} **Findings**: {}", result.findings_count()),
    ];

    if !result.findings.is_empty() {
        lines.push(String::new());
        lines.push("**Risk Details:**".to_string());
        for finding in result.findings.iter().take(max_items) {
            lines.push(format!("- [{}] {}", finding.severity, finding.description));
        }
        let remaining = result
            .findings_count()
            .saturating_sub(max_items.min(result.findings.len()));
        if remaining > 0 {
            lines.push(format!("- ... and {remaining} more"));
        }
    } else {
        lines.push(String::new());
        lines.push("No specific risk rules matched.".to_string());
    }

    if !result.params.is_empty() {
        let mut params_str =
            serde_json::to_string_pretty(&result.params).unwrap_or_else(|_| "{}".to_string());
        let chars: Vec<char> = params_str.chars().collect();
        if chars.len() > 500 {
            let prefix: String = chars[..497].iter().collect();
            params_str = format!("{prefix}...");
        }
        lines.push(String::new());
        lines.push("**Parameters:**".to_string());
        lines.push(format!("```json\n{params_str}\n```"));
    }

    lines.push(String::new());
    lines.push("\u{1f4a1} **Actions**".to_string());
    lines.push("- Approve: `/approval approve`".to_string());
    lines.push("- Deny: `/approval deny`".to_string());
    lines.push("- Cancel: `/approval cancel`".to_string());
    lines.push("- List: `/approval list`".to_string());

    lines.join("\n")
}
