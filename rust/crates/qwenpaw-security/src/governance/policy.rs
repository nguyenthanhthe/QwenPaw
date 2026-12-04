//! Two-layer governance policy engine (`builtin_rules` + `user_rules`),
//! Phase 1 deep detectors, Phase 1.5 shell danger checks, glob/fnmatch
//! matching, and YAML persistence.
//!
//! Mirrors `src/qwenpaw/governance/policy.py` and `src/qwenpaw/governance/detectors.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use qwenpaw_types::{QwenPawError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::governance::tool_registry::ToolRegistry;
use crate::shell_norm::{
    dir_dedupe_key_str, expand_user, normalize_guard_like_path, normalize_posix_line_continuations,
    shlex_split_platform,
};
use crate::tool_guard::guardians::{
    compile_python_regex, detect_shell_evasion, ensure_file_guard_paths, load_default_rules,
    GuardRule,
};
use crate::tool_guard::outbound_shell::search_rule_pattern;
use crate::tool_guard::resolve_auto_denied_rules;

/// Reason marker for system-managed ALLOW rules covering extra project dirs.
pub const EXTRA_PROJECT_DIR_RULE_REASON: &str = "Extra project dir";

/// Environment variables scrubbed from sandboxed child processes by default.
pub const DEFAULT_ENV_BLACKLIST: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
];

/// Default paths denied inside sandboxed execution environments.
pub const DEFAULT_SANDBOX_DENY_PATHS: &[&str] = &[
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.config/gcloud",
    "~/.azure",
    "~/.docker/config.json",
    "~/.env",
    "~/.claude",
    "~/Library/Keychains",
    "~/Library/Application Support/Google/Chrome/Default/Login Data",
    "~/Library/Application Support/Firefox/Profiles",
    "~/.git-credentials",
    "~/.gitconfig",
    "~/.terraformrc",
    "~/.vault-token",
    "~/.npmrc",
    "~/.yarnrc",
    "~/.pypirc",
    "~/.config/nix",
    "~/.netrc",
];

/// Policy tool names compiled into read-only sandbox mounts.
pub const FILE_READ_TOOLS: &[&str] = &["Read", "ViewImage", "ViewVideo", "SendFileToUser"];

/// Policy tool names compiled into read-write sandbox mounts.
pub const FILE_WRITE_TOOLS: &[&str] = &["Write", "Edit", "Append"];

const DEFAULT_SENSITIVE_PATHS: &[&str] = &[
    "~/.ssh/",
    "~/.aws/",
    "~/.gnupg/",
    "~/.kube/",
    "~/.config/gcloud/",
    "~/.azure/",
    "~/.docker/config.json",
    "~/.env",
    "~/.git-credentials",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
];

const BUILTIN_ASK_SPECS: &[(&str, &str)] = &[
    ("*(**/.env*)", "Env file may contain secrets/credentials"),
    ("*(**/.ssh/**)", "SSH credentials directory"),
    ("*(**/*.pem)", "Private key file"),
    ("*(**/*.key)", "Private key file"),
    ("*(**/*.p12)", "PKCS#12 certificate bundle"),
    ("*(**/*.pfx)", "PKCS#12 certificate bundle"),
    ("*(**/.aws/**)", "AWS credentials directory"),
    ("*(**/.gnupg/**)", "GPG keys directory"),
    ("*(**/.kube/**)", "Kubernetes config directory"),
    ("*(**/.netrc)", "Netrc login credentials file"),
    ("*(**/.npmrc)", "npm auth token file"),
    ("*(**/.pypirc)", "PyPI API token file"),
    ("*(**/api_key*)", "API key file by generic name"),
    ("*(**/apikey*)", "API key file by generic name"),
    (
        "*(**/.anthropic/**)",
        "Anthropic CLI/SDK config may contain API key",
    ),
    (
        "*(**/.config/anthropic/**)",
        "Anthropic config may contain API key",
    ),
    ("*(**/.openai/**)", "OpenAI config may contain API key"),
    (
        "*(**/.config/openai/**)",
        "OpenAI config (XDG) may contain API key",
    ),
    (
        "*(**/.codex/**)",
        "OpenAI Codex CLI config may contain API key",
    ),
    ("*(**/.gemini/**)", "Gemini CLI config may contain API key"),
    (
        "*(**/.config/gemini/**)",
        "Gemini config (XDG) may contain API key",
    ),
    (
        "*(**/.claude/**)",
        "Claude config/memory may contain API key",
    ),
    ("*(**/.cursor/**)", "Cursor config may contain token"),
    (
        "*(**/.copilot/**)",
        "GitHub Copilot config may contain token",
    ),
    ("*(**/.codeium/**)", "Codeium config may contain token"),
    ("*(**/.opencode/**)", "OpenCode config may contain API key"),
    ("*(**/.bashrc)", "Shell rc may export API keys"),
    ("*(**/.zshrc)", "Shell rc may export API keys"),
    ("*(**/.profile)", "Shell rc may export API keys"),
    ("*(**/.bash_profile)", "Shell rc may export API keys"),
    (
        "*(**/.bash_history)",
        "Shell history may contain typed secrets",
    ),
    (
        "*(**/.zsh_history)",
        "Shell history may contain typed secrets",
    ),
    (
        "*(**/Microsoft.PowerShell_profile.ps1)",
        "PS profile may setx API keys",
    ),
    (
        "*(**/ConsoleHost_history.txt)",
        "PowerShell may contain typed secrets",
    ),
    ("Bash(sudo *)", "Privilege escalation, ASK"),
    ("Bash(gh repo delete *)", "Repository deletion, ASK"),
    (
        "Bash(gh api -X DELETE *)",
        "Destructive GitHub API calls, ASK",
    ),
    (
        "Bash(gh api --method DELETE *)",
        "Destructive GitHub API calls, ASK",
    ),
    (
        "Bash(gh api --method=DELETE *)",
        "Destructive GitHub API calls, ASK",
    ),
];

const BUILTIN_DENY_SPECS: &[(&str, &str)] = &[("Bash(rm * -rf *//*)", "Root filesystem deletion")];

// ---------------------------------------------------------------------------
// Core data types
// ---------------------------------------------------------------------------

/// Policy evaluation action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceAction {
    Allow,
    Deny,
    Ask,
    SandboxFallback,
}

impl GovernanceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
            Self::SandboxFallback => "sandbox_fallback",
        }
    }
}

impl fmt::Display for GovernanceAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lightweight finding emitted by Phase 1 governance deep detectors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GovernanceFinding {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detector: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

/// Result of evaluating a tool call against [`GovernancePolicy`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GovernanceDecision {
    pub action: GovernanceAction,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_config: Option<crate::governance::resource_governor::SandboxConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<GovernanceFinding>>,
    pub source: String,
    pub approval_origin: String,
}

impl GovernanceDecision {
    pub fn new(action: GovernanceAction, reason: impl Into<String>) -> Self {
        Self {
            action,
            reason: reason.into(),
            sandbox_config: None,
            findings: None,
            source: "No rule hit".to_string(),
            approval_origin: "unknown".to_string(),
        }
    }

    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.source = source.into();
        self
    }

    pub fn with_findings(mut self, findings: Vec<GovernanceFinding>) -> Self {
        if !findings.is_empty() {
            self.findings = Some(findings);
        }
        self
    }

    pub fn with_approval_origin(mut self, origin: impl Into<String>) -> Self {
        self.approval_origin = origin.into();
        self
    }
}

/// Specification of a single tool call passed to [`GovernancePolicy::evaluate`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolCallSpec {
    pub tool_name: String,
    pub target: String,
    pub agent_id: String,
    pub session_id: String,
    #[serde(default)]
    pub raw_params: BTreeMap<String, Value>,
}

impl ToolCallSpec {
    pub fn new(
        tool_name: impl Into<String>,
        target: impl Into<String>,
        agent_id: impl Into<String>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            tool_name: tool_name.into(),
            target: target.into(),
            agent_id: agent_id.into(),
            session_id: session_id.into(),
            raw_params: BTreeMap::new(),
        }
    }

    pub fn with_raw_params(mut self, raw_params: BTreeMap<String, Value>) -> Self {
        self.raw_params = raw_params;
        self
    }
}

/// A single unified governance rule (`"ToolName(pattern)"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceRule {
    #[serde(rename = "match")]
    pub match_expr: String,
    #[serde(default = "default_deny")]
    pub action: GovernanceAction,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(
        default = "default_grantee",
        skip_serializing_if = "is_wildcard_grantee"
    )]
    pub grantee: String,
    #[serde(
        default = "default_duration",
        skip_serializing_if = "is_permanent_duration"
    )]
    pub duration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

fn default_deny() -> GovernanceAction {
    GovernanceAction::Deny
}
fn default_grantee() -> String {
    "*".to_string()
}
fn is_wildcard_grantee(s: &str) -> bool {
    s == "*"
}
fn default_duration() -> String {
    "permanent".to_string()
}
fn is_permanent_duration(s: &str) -> bool {
    s == "permanent"
}

impl GovernanceRule {
    pub fn new(
        match_expr: impl Into<String>,
        action: GovernanceAction,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            match_expr: match_expr.into(),
            action,
            reason: reason.into(),
            grantee: "*".to_string(),
            duration: "permanent".to_string(),
            session_id: None,
        }
    }

    pub fn matches_tool_call(&self, tc_spec: &ToolCallSpec, tool_type: &str) -> bool {
        if self.grantee != "*" && self.grantee != tc_spec.agent_id {
            return false;
        }
        if self.duration == "session" {
            if let Some(ref sid) = self.session_id {
                if !sid.is_empty() && (tc_spec.session_id.is_empty() || &tc_spec.session_id != sid)
                {
                    return false;
                }
            }
        }
        let Ok((rule_tool, rule_pattern)) = parse_match(&self.match_expr) else {
            return false;
        };
        if rule_tool != "*" && rule_tool != tc_spec.tool_name {
            return false;
        }
        let use_globmatch = rule_tool == "*" || tool_type == "file";
        if use_globmatch {
            glob_match(rule_pattern, &tc_spec.target)
        } else {
            fnmatch(&tc_spec.target, rule_pattern)
        }
    }
}

/// Pattern-based detection rule stored in `policy.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRuleConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default = "default_det_category")]
    pub category: String,
    #[serde(default = "default_det_severity")]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation: String,
}

fn default_det_category() -> String {
    "command_injection".to_string()
}
fn default_det_severity() -> String {
    "HIGH".to_string()
}

impl From<&GuardRule> for DetectionRuleConfig {
    fn from(r: &GuardRule) -> Self {
        Self {
            id: r.id.clone(),
            tools: r.tools.clone(),
            params: r.params.clone(),
            category: r.category.as_str().to_string(),
            severity: r.severity.as_str().to_string(),
            patterns: r.patterns.clone(),
            exclude_patterns: r.exclude_patterns.clone(),
            description: r.description.clone(),
            remediation: r.remediation.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Match parsing, fnmatch, and wcmatch-compatible glob_match
// ---------------------------------------------------------------------------

/// Parse `"ToolName(pattern)"` into `(tool_name, pattern)`.
pub fn parse_match(match_str: &str) -> Result<(&str, &str)> {
    let paren = match_str.find('(').ok_or_else(|| {
        QwenPawError::Validation(format!(
            "Invalid rule match syntax (missing '('): {match_str}"
        ))
    })?;
    let close = match_str.rfind(')').ok_or_else(|| {
        QwenPawError::Validation(format!(
            "Invalid rule match syntax (missing ')'): {match_str}"
        ))
    })?;
    if close <= paren {
        return Err(QwenPawError::Validation(format!(
            "Invalid rule match syntax: {match_str}"
        )));
    }
    Ok((&match_str[..paren], &match_str[paren + 1..close]))
}

/// Escape glob metacharacters (`*?[]{}!`) for literal directory rule prefixes.
pub fn glob_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}' | '!' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Unix `fnmatch` matching (`*` matches any string including `/`, `?` matches one char, `[...]` class).
pub fn fnmatch(text: &str, pattern: &str) -> bool {
    let regex_str = glob_pattern_to_regex(pattern, true);
    Regex::new(&regex_str).is_ok_and(|re| re.is_match(text))
}

fn normalize_glob_pattern_separators(pattern: &str) -> String {
    if !pattern.contains('\\') {
        return pattern.to_string();
    }
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < len {
        if chars[i] == '\\' {
            if i + 1 < len {
                let next = chars[i + 1];
                if next == '\\' {
                    // `glob_escape` doubles path backslashes (`C:\\Users` -> `C:/Users`).
                    out.push('/');
                    i += 2;
                    continue;
                }
                if matches!(next, '*' | '?' | '[' | ']' | '{' | '}' | '!') {
                    // Keep glob metacharacter escapes intact (`\[`, `\]`, etc.).
                    out.push('\\');
                    out.push(next);
                    i += 2;
                    continue;
                }
                // Unescaped Windows path separator (e.g. `C:\Users` -> `C:/Users`).
                out.push('/');
                i += 1;
                continue;
            }
            out.push('/');
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `wcmatch.glob`-compatible path glob matching supporting `**`, `{a,b}`,
/// `!negation`, `|` split, dotfiles, and `/**` directory self-match.
pub fn glob_match(pattern: &str, target: &str) -> bool {
    let target_norm = target.replace('\\', "/");
    let pattern_norm = normalize_glob_pattern_separators(pattern);

    let parts: Vec<&str> = split_unbraced(&pattern_norm, '|');
    let mut positive = Vec::new();
    let mut negative = Vec::new();
    for part in parts {
        if let Some(neg) = part.strip_prefix('!') {
            negative.push(neg);
        } else {
            positive.push(part);
        }
    }

    let matches_any = |pats: &[&str]| -> bool {
        pats.iter().any(|&pat| {
            for expanded in expand_braces(pat) {
                if glob_single_match(&expanded, &target_norm) {
                    return true;
                }
                if let Some(dir_pat) = expanded.strip_suffix("/**") {
                    if glob_single_match(dir_pat, &target_norm) {
                        return true;
                    }
                }
            }
            false
        })
    };

    if !negative.is_empty() && matches_any(&negative) {
        return false;
    }
    if positive.is_empty() {
        return !negative.is_empty();
    }
    matches_any(&positive)
}

fn glob_single_match(pattern: &str, target: &str) -> bool {
    let regex_str = glob_pattern_to_regex(pattern, false);
    Regex::new(&regex_str).is_ok_and(|re| re.is_match(target))
}

fn split_unbraced(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            c if c == sep && depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn expand_braces(pattern: &str) -> Vec<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut open = None;
    let mut close = None;
    let mut depth = 0usize;
    let mut escaped = false;

    for (i, &ch) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '{' {
            if depth == 0 {
                open = Some(i);
            }
            depth += 1;
        } else if ch == '}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                close = Some(i);
                break;
            }
        }
    }

    let (Some(o), Some(c)) = (open, close) else {
        return vec![pattern.to_string()];
    };
    let prefix: String = chars[..o].iter().collect();
    let body: String = chars[o + 1..c].iter().collect();
    let suffix: String = chars[c + 1..].iter().collect();
    let alternatives = split_unbraced(&body, ',');
    if alternatives.len() <= 1 {
        return vec![pattern.to_string()];
    }
    let mut out = Vec::new();
    for alt in alternatives {
        let combined = format!("{prefix}{alt}{suffix}");
        out.extend(expand_braces(&combined));
    }
    out
}

fn glob_pattern_to_regex(pattern: &str, star_matches_slash: bool) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let len = chars.len();
    let mut out = String::from("(?s)^");
    let mut i = 0;

    while i < len {
        let ch = chars[i];
        if ch == '\\' && i + 1 < len {
            out.push_str(&regex::escape(&chars[i + 1].to_string()));
            i += 2;
            continue;
        }
        if ch == '*' {
            if !star_matches_slash && i + 1 < len && chars[i + 1] == '*' {
                if i + 2 < len && chars[i + 2] == '/' {
                    out.push_str("(?:.*/)?");
                    i += 3;
                    continue;
                }
                out.push_str(".*");
                i += 2;
                continue;
            }
            if star_matches_slash {
                out.push_str(".*");
            } else {
                out.push_str("[^/]*");
            }
            i += 1;
            continue;
        }
        if ch == '?' {
            if star_matches_slash {
                out.push('.');
            } else {
                out.push_str("[^/]");
            }
            i += 1;
            continue;
        }
        if ch == '[' {
            let mut j = i + 1;
            if j < len && matches!(chars[j], '!' | '^') {
                j += 1;
            }
            if j < len && chars[j] == ']' {
                j += 1;
            }
            while j < len && chars[j] != ']' {
                j += 1;
            }
            if j < len {
                let mut inner = String::new();
                let mut k = i + 1;
                if matches!(chars[k], '!' | '^') {
                    inner.push('^');
                    k += 1;
                }
                while k < j {
                    let c = chars[k];
                    if c == '\\' {
                        inner.push_str("\\\\");
                    } else {
                        inner.push(c);
                    }
                    k += 1;
                }
                out.push('[');
                out.push_str(&inner);
                out.push(']');
                i = j + 1;
                continue;
            }
        }
        out.push_str(&regex::escape(&ch.to_string()));
        i += 1;
    }
    out.push('$');
    out
}

// ---------------------------------------------------------------------------
// Phase 1.5: Shell danger keyword check
// ---------------------------------------------------------------------------

/// Regex-based shell danger check supplementing fnmatch builtin deny rules.
pub fn check_shell_danger_keywords(command: &str) -> Option<&'static str> {
    static PATS: OnceLock<Vec<(fancy_regex::Regex, &'static str)>> = OnceLock::new();
    let compiled = PATS.get_or_init(|| {
        vec![
            (
                fancy_regex::Regex::new(
                    r"\brm\b(?=[^;|&]*\s+-[a-zA-Z]*[rR])[^;|&]*\s+/(?:\s|$|\*)",
                )
                .expect("valid"),
                "Recursive deletion targeting root filesystem",
            ),
            (
                fancy_regex::Regex::new(r":\(\)\s*\{\s*:\|:\s*&\s*\}").expect("valid"),
                "Fork bomb",
            ),
            (
                fancy_regex::Regex::new(r">\s*/dev/[sh]d[a-z]|\bdd\b[^;|&]*\bof\s*=\s*/dev/")
                    .expect("valid"),
                "Direct disk device write",
            ),
            (
                fancy_regex::Regex::new(r"\bmkfs\b").expect("valid"),
                "Filesystem formatting",
            ),
        ]
    });

    let normalized = command.split_whitespace().collect::<Vec<_>>().join(" ");
    for (pat, reason) in compiled {
        if pat.is_match(&normalized).unwrap_or(false) {
            return Some(*reason);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Phase 1: Deep security detectors (mirroring governance/detectors.py)
// ---------------------------------------------------------------------------

fn normalize_detector_path(raw_path: &str) -> String {
    let base = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    normalize_guard_like_path(raw_path, &base)
}

fn looks_like_detector_path(token: &str) -> bool {
    if token.is_empty() || token.starts_with('-') {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("data:")
    {
        return false;
    }
    token.starts_with('~')
        || token.starts_with('/')
        || token.starts_with("./")
        || token.starts_with("../")
        || token.contains('/')
        || token.contains('\\')
}

/// Detect access to configured `sensitive_paths` for file or shell tools.
pub fn detect_sensitive_paths(
    tool_name: &str,
    target: &str,
    tool_type: &str,
    sensitive_paths: &[String],
) -> Vec<GovernanceFinding> {
    if sensitive_paths.is_empty() || target.is_empty() {
        return Vec::new();
    }
    let mut sensitive_files = HashSet::new();
    let mut sensitive_dirs = HashSet::new();
    for sp in sensitive_paths {
        if sp.is_empty() {
            continue;
        }
        let norm = normalize_detector_path(sp);
        if sp.ends_with('/') || sp.ends_with('\\') || Path::new(&norm).is_dir() {
            sensitive_dirs.insert(norm);
        } else {
            sensitive_files.insert(norm);
        }
    }

    let is_sensitive = |abs: &str| -> bool {
        if abs.is_empty() {
            return false;
        }
        if sensitive_files.contains(abs) {
            return true;
        }
        for dir in &sensitive_dirs {
            let trimmed = dir.trim_end_matches(['/', '\\']);
            if trimmed.is_empty() {
                continue;
            }
            if abs == trimmed
                || abs.starts_with(&format!("{trimmed}/"))
                || abs.starts_with(&format!("{trimmed}\\"))
            {
                return true;
            }
        }
        false
    };

    let mut findings = Vec::new();
    if tool_type == "shell" {
        let normalized_cmd;
        let cmd = if cfg!(windows) {
            target
        } else {
            normalized_cmd = normalize_posix_line_continuations(target);
            &normalized_cmd
        };
        let tokens = match shlex_split_platform(cmd) {
            Ok(t) => t,
            Err(()) => cmd.split_whitespace().map(str::to_string).collect(),
        };
        let mut seen = HashSet::new();
        for tok in tokens {
            let clean = tok.trim_matches(|c| c == '\'' || c == '"').to_string();
            if !looks_like_detector_path(&clean) || !seen.insert(clean.clone()) {
                continue;
            }
            let abs = normalize_detector_path(&clean);
            if is_sensitive(&abs) {
                let mut meta = BTreeMap::new();
                meta.insert("resolved_path".to_string(), json!(abs));
                let snippet: String = target.chars().take(100).collect();
                findings.push(GovernanceFinding {
                    id: format!("GUARD-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    rule_id: "SENSITIVE_FILE_BLOCK".to_string(),
                    category: "sensitive_file_access".to_string(),
                    severity: "HIGH".to_string(),
                    title: "[HIGH] Access to sensitive file is blocked".to_string(),
                    description: format!(
                        "Tool '{tool_name}' attempted to access sensitive file: {clean}"
                    ),
                    tool_name: tool_name.to_string(),
                    param_name: Some("command".to_string()),
                    matched_value: Some(clean),
                    matched_pattern: Some(abs),
                    snippet: Some(snippet),
                    remediation: Some(
                        "Use a non-sensitive file path, or remove this path from policy sensitive_paths.".to_string(),
                    ),
                    detector: Some("sensitive_path_detector".to_string()),
                    metadata: meta,
                });
            }
        }
    } else {
        let abs = normalize_detector_path(target);
        if is_sensitive(&abs) {
            let mut meta = BTreeMap::new();
            meta.insert("resolved_path".to_string(), json!(abs));
            findings.push(GovernanceFinding {
                id: format!("GUARD-{}", &Uuid::new_v4().simple().to_string()[..12]),
                rule_id: "SENSITIVE_FILE_BLOCK".to_string(),
                category: "sensitive_file_access".to_string(),
                severity: "HIGH".to_string(),
                title: "[HIGH] Access to sensitive file is blocked".to_string(),
                description: format!(
                    "Tool '{tool_name}' attempted to access sensitive file: {target}"
                ),
                tool_name: tool_name.to_string(),
                param_name: Some("target".to_string()),
                matched_value: Some(target.to_string()),
                matched_pattern: Some(abs),
                snippet: Some(target.to_string()),
                remediation: Some(
                    "Use a non-sensitive file path, or remove this path from policy sensitive_paths.".to_string(),
                ),
                detector: Some("sensitive_path_detector".to_string()),
                metadata: meta,
            });
        }
    }
    findings
}

/// Match tool target and `raw_params` against [`DetectionRuleConfig`] regex rules.
pub fn detect_dangerous_patterns(
    tool_name: &str,
    target: &str,
    detection_rules: &[DetectionRuleConfig],
    raw_params: &BTreeMap<String, Value>,
    registry: &ToolRegistry,
) -> Vec<GovernanceFinding> {
    let guard_tool_name = match tool_name {
        "Bash" => "execute_shell_command",
        "Read" => "read_file",
        "Write" => "write_file",
        "Edit" => "edit_file",
        other => other,
    };
    let primary_param = {
        let p = registry.get_target_param(tool_name);
        if p.is_empty() {
            "target".to_string()
        } else {
            p.to_string()
        }
    };

    let mut scan_values: Vec<(String, String)> = Vec::new();
    if !target.is_empty() {
        scan_values.push((primary_param.clone(), target.to_string()));
    }
    for (k, v) in raw_params {
        if k == &primary_param && !target.is_empty() {
            continue;
        }
        let s = match v {
            Value::Null => String::new(),
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if !s.is_empty() {
            scan_values.push((k.clone(), s));
        }
    }

    let mut findings = Vec::new();
    for rule in detection_rules {
        if !rule.tools.is_empty()
            && !rule
                .tools
                .iter()
                .any(|t| t == tool_name || t == guard_tool_name)
        {
            continue;
        }
        let compiled_excl: Vec<_> = rule
            .exclude_patterns
            .iter()
            .filter_map(|p| compile_python_regex(p, true).ok())
            .collect();
        let compiled_pats: Vec<_> = rule
            .patterns
            .iter()
            .filter_map(|p| {
                compile_python_regex(p, true)
                    .ok()
                    .map(|re| (p.as_str(), re, p.contains("(?P<outbound_executable>")))
            })
            .collect();

        for (param_name, val_str) in &scan_values {
            if !rule.params.is_empty() && !rule.params.iter().any(|p| p == param_name) {
                continue;
            }
            if compiled_excl
                .iter()
                .any(|ep| ep.is_match(val_str).unwrap_or(false))
            {
                continue;
            }
            for (raw_pat, re, has_outbound) in &compiled_pats {
                if let Some(m) = search_rule_pattern(re, val_str, *has_outbound) {
                    let snippet: String = val_str.chars().take(120).collect();
                    findings.push(GovernanceFinding {
                        id: format!("GUARD-{}", &Uuid::new_v4().simple().to_string()[..12]),
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        severity: rule.severity.clone(),
                        title: format!("[{}] {}", rule.severity, rule.description),
                        description: if rule.description.is_empty() {
                            format!(
                                "Rule {} matched parameter '{param_name}' of tool '{tool_name}'.",
                                rule.id
                            )
                        } else {
                            rule.description.clone()
                        },
                        tool_name: tool_name.to_string(),
                        param_name: Some(param_name.clone()),
                        matched_value: Some(m.matched),
                        matched_pattern: Some((*raw_pat).to_string()),
                        snippet: Some(snippet),
                        remediation: if rule.remediation.is_empty() {
                            None
                        } else {
                            Some(rule.remediation.clone())
                        },
                        detector: Some("pattern_detector".to_string()),
                        metadata: BTreeMap::new(),
                    });
                    break;
                }
            }
        }
    }
    findings
}

/// Run all Phase 1 deep security detectors for a single tool call.
#[allow(clippy::too_many_arguments)]
pub fn run_deep_scan(
    tool_name: &str,
    target: &str,
    tool_type: &str,
    sensitive_paths: &[String],
    detection_rules: &[DetectionRuleConfig],
    shell_evasion_checks: &BTreeMap<String, bool>,
    raw_params: &BTreeMap<String, Value>,
    registry: &ToolRegistry,
) -> Vec<GovernanceFinding> {
    let mut findings = Vec::new();
    let effective_target = if tool_type == "shell" && !cfg!(windows) {
        normalize_posix_line_continuations(target)
    } else {
        target.to_string()
    };

    if !sensitive_paths.is_empty() {
        findings.extend(detect_sensitive_paths(
            tool_name,
            &effective_target,
            tool_type,
            sensitive_paths,
        ));
    }

    if !detection_rules.is_empty() && (!effective_target.is_empty() || !raw_params.is_empty()) {
        findings.extend(detect_dangerous_patterns(
            tool_name,
            &effective_target,
            detection_rules,
            raw_params,
            registry,
        ));
    }

    if tool_type == "shell" && !effective_target.is_empty() && !shell_evasion_checks.is_empty() {
        for f in detect_shell_evasion(&effective_target, shell_evasion_checks) {
            findings.push(GovernanceFinding {
                id: f.id,
                rule_id: f.rule_id,
                category: f.category.as_str().to_string(),
                severity: f.severity.as_str().to_string(),
                title: f.title,
                description: f.description,
                tool_name: tool_name.to_string(),
                param_name: f.param_name,
                matched_value: f.matched_value,
                matched_pattern: f.matched_pattern,
                snippet: f.snippet,
                remediation: f.remediation,
                detector: Some("shell_evasion_detector".to_string()),
                metadata: f.metadata,
            });
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// Default rule constructors
// ---------------------------------------------------------------------------

/// Return the built-in system protection rules (`DEFAULT_BUILTIN_RULES`).
pub fn default_builtin_rules() -> Vec<GovernanceRule> {
    let mut rules: Vec<GovernanceRule> = BUILTIN_ASK_SPECS
        .iter()
        .map(|&(m, r)| GovernanceRule::new(m, GovernanceAction::Ask, r))
        .collect();
    for &(m, r) in BUILTIN_DENY_SPECS {
        rules.push(GovernanceRule::new(m, GovernanceAction::Deny, r));
    }
    rules
}

/// Return path-level default user rules for cold start.
pub fn default_user_rules() -> Vec<GovernanceRule> {
    let specs: &[(&str, &str)] = &[
        ("Read(WORKSPACE_DIR/**)", "File read within workspace"),
        ("Write(WORKSPACE_DIR/**)", "File write within workspace"),
        ("Edit(WORKSPACE_DIR/**)", "File edit within workspace"),
        ("Append(WORKSPACE_DIR/**)", "File append within workspace"),
        ("Grep(WORKSPACE_DIR/**)", "Content search within workspace"),
        ("Glob(WORKSPACE_DIR/**)", "File listing within workspace"),
        ("ViewImage(WORKSPACE_DIR/**)", "Image view within workspace"),
        ("ViewVideo(WORKSPACE_DIR/**)", "Video view within workspace"),
        (
            "SendFileToUser(WORKSPACE_DIR/**)",
            "File send within workspace",
        ),
        (
            "DesktopScreenshot(WORKSPACE_DIR/**)",
            "File send within workspace",
        ),
        ("*(/tmp/**)", "Scratch directory access for tmp"),
        ("*(CODING_PROJECT_DIR/**)", "Coding project dir"),
        ("Bash(gh)", "GitHub CLI operations"),
        ("Bash(gh *)", "GitHub CLI operations"),
    ];
    specs
        .iter()
        .map(|&(m, r)| GovernanceRule::new(m, GovernanceAction::Allow, r))
        .collect()
}

/// Return bundled detection rules converted from `dangerous_shell_commands.yaml`.
pub fn default_detection_rules() -> Vec<DetectionRuleConfig> {
    load_default_rules()
        .iter()
        .map(DetectionRuleConfig::from)
        .collect()
}

/// Return default shell-evasion check enablement map (all 7 enabled).
pub fn default_shell_evasion_checks() -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    for &name in crate::tool_guard::SHELL_EVASION_CHECK_NAMES {
        map.insert(name.to_string(), true);
    }
    map
}

// ---------------------------------------------------------------------------
// GovernancePolicy
// ---------------------------------------------------------------------------

/// Two-layer governance policy engine (`builtin_rules` + `user_rules`).
#[derive(Debug, Clone)]
pub struct GovernancePolicy {
    pub version: String,
    pub builtin_rules: Vec<GovernanceRule>,
    pub user_rules: Vec<GovernanceRule>,
    pub env_blacklist: Vec<String>,
    pub audit_level: String,
    pub execution_level: String,
    pub sensitive_paths: Vec<String>,
    pub shell_evasion_checks: BTreeMap<String, bool>,
    pub detection_rules: Vec<DetectionRuleConfig>,
    pub applied_migrations: Vec<String>,
    registry: ToolRegistry,
}

impl Default for GovernancePolicy {
    fn default() -> Self {
        Self::create_default("", "", &[])
    }
}

impl GovernancePolicy {
    /// Construct a cold-start v2.0 policy with all built-in protections and defaults.
    pub fn create_default(
        workspace_dir: &str,
        coding_project_dir: &str,
        extra_project_dirs: &[String],
    ) -> Self {
        let mut builtin_rules = default_builtin_rules();
        let default_user = default_user_rules();
        let applied_migrations: Vec<String> = {
            let mut m: Vec<String> = default_user.iter().map(|r| r.match_expr.clone()).collect();
            m.sort();
            m
        };
        let mut user_rules = default_user;
        let cpd = if coding_project_dir.is_empty() {
            workspace_dir
        } else {
            coding_project_dir
        };
        if !workspace_dir.is_empty() {
            resolve_placeholders(&mut builtin_rules, workspace_dir, cpd);
            resolve_placeholders(&mut user_rules, workspace_dir, cpd);
        }
        user_rules =
            sync_extra_project_dir_rules(user_rules, workspace_dir, cpd, extra_project_dirs);

        Self {
            version: "2.0".to_string(),
            builtin_rules,
            user_rules,
            env_blacklist: DEFAULT_ENV_BLACKLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            audit_level: "all".to_string(),
            execution_level: "smart".to_string(),
            sensitive_paths: DEFAULT_SENSITIVE_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            shell_evasion_checks: default_shell_evasion_checks(),
            detection_rules: default_detection_rules(),
            applied_migrations,
            registry: ToolRegistry::with_builtins(),
        }
    }

    pub fn with_registry(mut self, registry: ToolRegistry) -> Self {
        self.registry = registry;
        self
    }

    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut ToolRegistry {
        &mut self.registry
    }

    /// Read-only snapshot merging `builtin_rules` + `user_rules`.
    pub fn rules(&self) -> Vec<GovernanceRule> {
        let mut merged = self.builtin_rules.clone();
        merged.extend(self.user_rules.clone());
        merged
    }

    /// Three-phase policy evaluation matching `policy.py::GovernancePolicy.evaluate`.
    pub fn evaluate(&self, tc_spec: &ToolCallSpec) -> GovernanceDecision {
        // Phase 0: ToolRegistry type check
        let tool_type = self.registry.get_type(&tc_spec.tool_name).to_string();
        if tool_type == "unknown" {
            return GovernanceDecision::new(
                GovernanceAction::Deny,
                format!("Unregistered tool: {}", tc_spec.tool_name),
            )
            .with_source("unknown tool");
        }
        if tool_type == "internal" {
            return GovernanceDecision::new(GovernanceAction::Allow, "internal");
        }

        let skip_deep_scan = self.execution_level.eq_ignore_ascii_case("off");

        // Phase 1: Deep security scan
        let mut findings = Vec::new();
        if !skip_deep_scan {
            let effective_sensitive = ensure_file_guard_paths(self.sensitive_paths.clone());
            findings = run_deep_scan(
                &tc_spec.tool_name,
                &tc_spec.target,
                &tool_type,
                &effective_sensitive,
                &self.detection_rules,
                &self.shell_evasion_checks,
                &tc_spec.raw_params,
                &self.registry,
            );
            let auto_denied_ids = resolve_auto_denied_rules(None);
            let auto_denied_findings: Vec<GovernanceFinding> = findings
                .iter()
                .filter(|f| auto_denied_ids.contains(&f.rule_id))
                .cloned()
                .collect();
            if !auto_denied_findings.is_empty() {
                let top = top_finding(&auto_denied_findings);
                let reason = if !top.description.is_empty() {
                    top.description.clone()
                } else {
                    top.title.clone()
                };
                return GovernanceDecision::new(GovernanceAction::Deny, reason)
                    .with_findings(findings)
                    .with_source(findings_source(&auto_denied_findings));
            }
        }

        let sensitive_path_findings: Vec<GovernanceFinding> = findings
            .iter()
            .filter(|f| f.rule_id == "SENSITIVE_FILE_BLOCK")
            .cloned()
            .collect();

        let critical_findings: Vec<GovernanceFinding> = findings
            .iter()
            .filter(|f| f.severity == "CRITICAL")
            .cloned()
            .collect();

        // Phase 1.5: Shell danger keyword detection
        if tool_type == "shell" && !tc_spec.target.is_empty() {
            if let Some(danger_reason) = check_shell_danger_keywords(&tc_spec.target) {
                return GovernanceDecision::new(GovernanceAction::Deny, danger_reason)
                    .with_findings(findings)
                    .with_source("shell_danger_keywords");
            }
        }

        // Phase 2: builtin_rules + user_rules (first-match-wins)
        let is_strict = self.execution_level == "strict";

        for (layer_name, rules) in [
            ("builtin_rules", &self.builtin_rules),
            ("user_rules", &self.user_rules),
        ] {
            for rule in rules {
                if rule.matches_tool_call(tc_spec, &tool_type) {
                    if rule.action == GovernanceAction::Allow && is_strict {
                        return GovernanceDecision::new(
                            GovernanceAction::Ask,
                            "STRICT mode: all tool calls require approval",
                        )
                        .with_findings(findings)
                        .with_source("STRICT mode");
                    }
                    if rule.action == GovernanceAction::Allow && !critical_findings.is_empty() {
                        let top = top_finding(&critical_findings);
                        let reason = if !top.description.is_empty() {
                            top.description.clone()
                        } else {
                            top.title.clone()
                        };
                        return GovernanceDecision::new(GovernanceAction::Ask, reason)
                            .with_findings(findings)
                            .with_source(findings_source(&critical_findings));
                    }
                    if rule.action == GovernanceAction::Allow && !sensitive_path_findings.is_empty()
                    {
                        return self.apply_execution_level_fallback(&sensitive_path_findings);
                    }
                    return GovernanceDecision::new(rule.action, rule.reason.clone())
                        .with_findings(findings)
                        .with_source(layer_name);
                }
            }
        }

        // Phase 3: Fallback + execution_level threshold
        if tool_type == "shell" {
            if is_strict {
                return GovernanceDecision::new(
                    GovernanceAction::Ask,
                    "STRICT mode: all tool calls require approval",
                )
                .with_findings(findings)
                .with_source("STRICT mode");
            }
            if !findings.is_empty() {
                let fb = self.apply_execution_level_fallback(&findings);
                if fb.action != GovernanceAction::Allow {
                    return fb;
                }
            }
            return GovernanceDecision::new(GovernanceAction::SandboxFallback, "sandbox fallback")
                .with_findings(findings)
                .with_source("sandbox");
        }

        self.apply_execution_level_fallback(&findings)
    }

    fn apply_execution_level_fallback(&self, findings: &[GovernanceFinding]) -> GovernanceDecision {
        let level = self.execution_level.as_str();
        if findings.is_empty() {
            if level == "strict" {
                return GovernanceDecision::new(
                    GovernanceAction::Ask,
                    "STRICT mode: all tool calls require approval",
                )
                .with_source("fallback");
            }
            return GovernanceDecision::new(
                GovernanceAction::Allow,
                format!("{} mode: no findings, no rule hit.", level.to_uppercase()),
            )
            .with_source("fallback");
        }

        let top = top_finding(findings);
        let finding_reason = if !top.description.is_empty() {
            top.description.clone()
        } else {
            top.title.clone()
        };
        let finding_source = findings_source(findings);
        let max_sev = max_finding_severity(findings);

        if level == "strict" {
            return GovernanceDecision::new(GovernanceAction::Ask, finding_reason)
                .with_findings(findings.to_vec())
                .with_source(finding_source);
        }
        if matches!(level, "smart" | "jev") {
            if matches!(max_sev, "INFO" | "LOW") {
                return GovernanceDecision::new(GovernanceAction::Allow, finding_reason)
                    .with_findings(findings.to_vec())
                    .with_source(finding_source);
            }
            let origin = if self.is_bundled_risk_only(findings) {
                "soft_risk"
            } else {
                "mandatory"
            };
            return GovernanceDecision::new(GovernanceAction::Ask, finding_reason)
                .with_findings(findings.to_vec())
                .with_source(finding_source)
                .with_approval_origin(origin);
        }

        GovernanceDecision::new(GovernanceAction::Ask, finding_reason)
            .with_findings(findings.to_vec())
            .with_source(finding_source)
    }

    fn is_bundled_risk_only(&self, findings: &[GovernanceFinding]) -> bool {
        if findings.is_empty() {
            return false;
        }
        let defaults: BTreeMap<String, DetectionRuleConfig> = default_detection_rules()
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        let effective: BTreeMap<String, &DetectionRuleConfig> = self
            .detection_rules
            .iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        findings.iter().all(|f| {
            f.detector.as_deref() == Some("pattern_detector")
                && defaults
                    .get(&f.rule_id)
                    .is_some_and(|d| effective.get(&f.rule_id).copied() == Some(d))
        })
    }

    /// Determine which rule layer (`builtin_rules`, `user_rules`, or `fallback`) matches `tc_spec`.
    pub fn evaluate_source(&self, tc_spec: &ToolCallSpec) -> &'static str {
        let tool_type = self.registry.get_type(&tc_spec.tool_name);
        if self
            .builtin_rules
            .iter()
            .any(|r| r.matches_tool_call(tc_spec, tool_type))
        {
            return "builtin_rules";
        }
        if self
            .user_rules
            .iter()
            .any(|r| r.matches_tool_call(tc_spec, tool_type))
        {
            return "user_rules";
        }
        "fallback"
    }

    /// Prepend a rule to `user_rules`, deduplicating identical rule identities.
    pub fn add_rule(&mut self, rule: GovernanceRule) {
        self.user_rules.retain(|r| {
            !(r.match_expr == rule.match_expr
                && r.action == rule.action
                && r.grantee == rule.grantee
                && r.duration == rule.duration
                && r.session_id == rule.session_id)
        });
        self.user_rules.insert(0, rule);
    }

    /// Remove a rule from `user_rules` by 0-based index.
    pub fn remove_rule(&mut self, index: usize) -> bool {
        if index < self.user_rules.len() {
            self.user_rules.remove(index);
            true
        } else {
            false
        }
    }
}

const SEVERITY_ORDER: &[&str] = &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

fn max_finding_severity(findings: &[GovernanceFinding]) -> &'static str {
    for &sev in SEVERITY_ORDER {
        if findings.iter().any(|f| f.severity == sev) {
            return sev;
        }
    }
    "SAFE"
}

fn top_finding(findings: &[GovernanceFinding]) -> &GovernanceFinding {
    for &sev in SEVERITY_ORDER {
        if let Some(f) = findings.iter().find(|f| f.severity == sev) {
            return f;
        }
    }
    &findings[0]
}

fn findings_source(findings: &[GovernanceFinding]) -> &'static str {
    if findings.is_empty() {
        return "builtin_rules";
    }
    let top = top_finding(findings);
    match top.detector.as_deref() {
        Some("sensitive_path_detector") => "sensitive_paths",
        Some("pattern_detector") => "detection_rules",
        Some("shell_evasion_detector") => "shell_evasion_checks",
        _ => "detection_rules",
    }
}

// ---------------------------------------------------------------------------
// YAML load / save & placeholder helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PolicyYamlFile {
    #[serde(default = "default_yaml_version")]
    version: String,
    #[serde(default = "default_exec_level")]
    execution_level: String,
    #[serde(default = "default_audit_level")]
    audit_level: String,
    #[serde(default)]
    env_blacklist: Vec<String>,
    #[serde(default)]
    user_rules: Vec<GovernanceRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    applied_migrations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sensitive_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    shell_evasion_checks: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    detection_rules: Vec<DetectionRuleConfig>,
}

fn default_yaml_version() -> String {
    "1.0".to_string()
}
fn default_exec_level() -> String {
    "smart".to_string()
}
fn default_audit_level() -> String {
    "all".to_string()
}

fn resolve_placeholders(
    rules: &mut [GovernanceRule],
    workspace_dir: &str,
    coding_project_dir: &str,
) {
    for rule in rules {
        if !workspace_dir.is_empty() && rule.match_expr.contains("WORKSPACE_DIR") {
            rule.match_expr = rule.match_expr.replace("WORKSPACE_DIR", workspace_dir);
        }
        if !coding_project_dir.is_empty() && rule.match_expr.contains("CODING_PROJECT_DIR") {
            rule.match_expr = rule
                .match_expr
                .replace("CODING_PROJECT_DIR", coding_project_dir);
        }
    }
}

fn unresolve_placeholders(
    rules: &mut [GovernanceRule],
    workspace_dir: &str,
    coding_project_dir: &str,
) {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    if !coding_project_dir.is_empty() && coding_project_dir != workspace_dir {
        pairs.push((coding_project_dir, "CODING_PROJECT_DIR"));
    }
    if !workspace_dir.is_empty() {
        pairs.push((workspace_dir, "WORKSPACE_DIR"));
    }
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    for rule in rules {
        if rule.reason == EXTRA_PROJECT_DIR_RULE_REASON {
            continue;
        }
        for &(actual, placeholder) in &pairs {
            if !actual.is_empty() && rule.match_expr.contains(actual) {
                rule.match_expr = rule.match_expr.replace(actual, placeholder);
            }
        }
    }
}

fn dir_dedupe_key(raw: &str) -> String {
    dir_dedupe_key_str(raw)
}

fn sync_extra_project_dir_rules(
    user_rules: Vec<GovernanceRule>,
    workspace_dir: &str,
    coding_project_dir: &str,
    extra_project_dirs: &[String],
) -> Vec<GovernanceRule> {
    let mut covered = HashSet::new();
    for raw in [coding_project_dir, workspace_dir] {
        let key = dir_dedupe_key(raw);
        if !key.is_empty() {
            covered.insert(key);
        }
    }

    let mut desired = Vec::new();
    for raw in extra_project_dirs {
        let key = dir_dedupe_key(raw);
        if key.is_empty() || !covered.insert(key) {
            continue;
        }
        desired.push(expand_user(raw));
    }

    let existing_matches: HashSet<String> = user_rules
        .iter()
        .filter(|r| r.reason == EXTRA_PROJECT_DIR_RULE_REASON)
        .map(|r| r.match_expr.clone())
        .collect();
    let desired_matches: HashSet<String> = desired
        .iter()
        .map(|p| format!("*({}/**)", glob_escape(p)))
        .collect();

    let mut kept: Vec<GovernanceRule> = user_rules
        .into_iter()
        .filter(|r| {
            r.reason != EXTRA_PROJECT_DIR_RULE_REASON || desired_matches.contains(&r.match_expr)
        })
        .collect();

    for path in desired {
        let m = format!("*({}/**)", glob_escape(&path));
        if existing_matches.contains(&m) {
            continue;
        }
        kept.push(GovernanceRule::new(
            m,
            GovernanceAction::Allow,
            EXTRA_PROJECT_DIR_RULE_REASON,
        ));
    }
    kept
}

/// Load a [`GovernancePolicy`] from `policy_dir/policy.yaml`, falling back to
/// defaults when missing or corrupt.
pub fn load_governance_policy(
    policy_dir: &Path,
    workspace_dir: &str,
    coding_project_dir: &str,
    extra_project_dirs: &[String],
) -> GovernancePolicy {
    let path = policy_dir.join("policy.yaml");
    if !path.is_file() {
        return GovernancePolicy::create_default(
            workspace_dir,
            coding_project_dir,
            extra_project_dirs,
        );
    }
    let Ok(content) = fs::read_to_string(&path) else {
        return GovernancePolicy::create_default(
            workspace_dir,
            coding_project_dir,
            extra_project_dirs,
        );
    };
    let Ok(parsed) = serde_yaml::from_str::<PolicyYamlFile>(&content) else {
        return GovernancePolicy::create_default(
            workspace_dir,
            coding_project_dir,
            extra_project_dirs,
        );
    };

    let mut builtin_rules = default_builtin_rules();
    let default_user = default_user_rules();
    let applied_set: HashSet<String> = parsed.applied_migrations.iter().cloned().collect();

    let cpd = if coding_project_dir.is_empty() {
        workspace_dir
    } else {
        coding_project_dir
    };

    let mut user_rules = if parsed.user_rules.is_empty() {
        default_user.clone()
    } else {
        let mut merged = parsed.user_rules;
        for dr in &default_user {
            if applied_set.contains(&dr.match_expr) {
                continue;
            }
            let mut resolved_copy = dr.clone();
            if !workspace_dir.is_empty() {
                resolve_placeholders(std::slice::from_mut(&mut resolved_copy), workspace_dir, cpd);
            }
            if !merged
                .iter()
                .any(|r| r.match_expr == dr.match_expr || r.match_expr == resolved_copy.match_expr)
            {
                merged.push(dr.clone());
            }
        }
        merged
    };

    let mut applied_migrations: Vec<String> = applied_set
        .union(&default_user.iter().map(|r| r.match_expr.clone()).collect())
        .cloned()
        .collect();
    applied_migrations.sort();

    let env_blacklist = if parsed.env_blacklist.is_empty() {
        DEFAULT_ENV_BLACKLIST
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        parsed.env_blacklist
    };

    let execution_level = match parsed.execution_level.as_str() {
        "off" | "auto" | "smart" | "jev" | "strict" => parsed.execution_level,
        _ => "smart".to_string(),
    };

    // Merge bundled defaults with user overrides
    let mut det_map: BTreeMap<String, DetectionRuleConfig> = default_detection_rules()
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    for r in parsed.detection_rules {
        det_map.insert(r.id.clone(), r);
    }
    let detection_rules: Vec<DetectionRuleConfig> = det_map.into_values().collect();

    if !workspace_dir.is_empty() {
        resolve_placeholders(&mut builtin_rules, workspace_dir, cpd);
        resolve_placeholders(&mut user_rules, workspace_dir, cpd);
    }
    user_rules = sync_extra_project_dir_rules(user_rules, workspace_dir, cpd, extra_project_dirs);

    GovernancePolicy {
        version: parsed.version,
        builtin_rules,
        user_rules,
        env_blacklist,
        audit_level: parsed.audit_level,
        execution_level,
        sensitive_paths: parsed.sensitive_paths,
        shell_evasion_checks: parsed.shell_evasion_checks,
        detection_rules,
        applied_migrations,
        registry: ToolRegistry::with_builtins(),
    }
}

/// Atomically persist `policy` to `policy_dir/policy.yaml`, restoring
/// `WORKSPACE_DIR` / `CODING_PROJECT_DIR` placeholders and omitting `builtin_rules`.
pub fn save_governance_policy(
    policy: &GovernancePolicy,
    policy_dir: &Path,
    workspace_dir: &str,
    coding_project_dir: &str,
) -> Result<()> {
    fs::create_dir_all(policy_dir)?;
    let mut user_rules: Vec<GovernanceRule> = policy
        .user_rules
        .iter()
        .filter(|r| r.reason != EXTRA_PROJECT_DIR_RULE_REASON)
        .cloned()
        .collect();

    if !workspace_dir.is_empty() {
        let cpd = if coding_project_dir.is_empty() {
            workspace_dir
        } else {
            coding_project_dir
        };
        unresolve_placeholders(&mut user_rules, workspace_dir, cpd);
    }

    let bundled_ids: HashSet<String> = default_detection_rules()
        .into_iter()
        .map(|r| r.id)
        .collect();
    let user_detection_rules: Vec<DetectionRuleConfig> = policy
        .detection_rules
        .iter()
        .filter(|r| !bundled_ids.contains(&r.id))
        .cloned()
        .collect();

    let file_obj = PolicyYamlFile {
        version: policy.version.clone(),
        execution_level: policy.execution_level.clone(),
        audit_level: policy.audit_level.clone(),
        env_blacklist: policy.env_blacklist.clone(),
        user_rules,
        applied_migrations: policy.applied_migrations.clone(),
        sensitive_paths: policy.sensitive_paths.clone(),
        shell_evasion_checks: policy.shell_evasion_checks.clone(),
        detection_rules: user_detection_rules,
    };

    let yaml = serde_yaml::to_string(&file_obj)
        .map_err(|e| QwenPawError::Config(format!("Failed to serialize policy YAML: {e}")))?;

    let target_path = policy_dir.join("policy.yaml");
    let tmp_path = policy_dir.join(format!(".policy.{}.tmp", Uuid::new_v4().simple()));
    fs::write(&tmp_path, yaml)?;
    fs::rename(&tmp_path, &target_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_match_handles_globstar_braces_negation_and_self_match() {
        assert!(glob_match("**/.env*", ".env"));
        assert!(glob_match("**/.env*", "/ws/sub/.env.local"));
        assert!(glob_match("**/.ssh/**", "/home/alice/.ssh"));
        assert!(glob_match("**/.ssh/**", "/home/alice/.ssh/id_rsa"));
        assert!(glob_match("/ws/**", "/ws"));
        assert!(glob_match("/ws/**", "/ws/src/main.rs"));
        assert!(!glob_match("/ws/**", "/ws_evil/main.rs"));
        assert!(glob_match("*.{pem,key}", "cert.pem"));
        assert!(glob_match("*.{pem,key}", "priv.key"));
        assert!(!glob_match("*.{pem,key}", "readme.md"));
    }

    #[test]
    fn policy_three_phase_evaluation_and_yaml_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        let pol_dir = tmp.path().join("policy");
        let ws_str = ws.to_string_lossy().to_string();

        let policy = GovernancePolicy::create_default(&ws_str, "", &[]);

        // Phase 0: unknown tool denied, internal tool allowed
        let unk = policy.evaluate(&ToolCallSpec::new("TotallyUnknown", "x", "a1", "s1"));
        assert_eq!(unk.action, GovernanceAction::Deny);
        let int = policy.evaluate(&ToolCallSpec::new("GetCurrentTime", "", "a1", "s1"));
        assert_eq!(int.action, GovernanceAction::Allow);

        // Phase 1.5: catastrophic root rm denied
        let rm = policy.evaluate(&ToolCallSpec::new("Bash", "rm -rf /", "a1", "s1"));
        assert_eq!(rm.action, GovernanceAction::Deny);

        // Phase 2: builtin ASK on .env inside workspace
        let env_read = policy.evaluate(&ToolCallSpec::new(
            "Read",
            format!("{ws_str}/.env"),
            "a1",
            "s1",
        ));
        assert_eq!(env_read.action, GovernanceAction::Ask);
        assert_eq!(env_read.source, "builtin_rules");

        // Phase 2: workspace file read allowed
        let ok_read = policy.evaluate(&ToolCallSpec::new(
            "Read",
            format!("{ws_str}/src/lib.rs"),
            "a1",
            "s1",
        ));
        assert_eq!(ok_read.action, GovernanceAction::Allow);
        assert_eq!(ok_read.source, "user_rules");

        // Phase 3: benign shell command falls back to sandbox
        let sh = policy.evaluate(&ToolCallSpec::new("Bash", "ls -la", "a1", "s1"));
        assert_eq!(sh.action, GovernanceAction::SandboxFallback);

        // YAML save & reload roundtrip restores placeholders cleanly
        save_governance_policy(&policy, &pol_dir, &ws_str, "").unwrap();
        let raw_yaml = fs::read_to_string(pol_dir.join("policy.yaml")).unwrap();
        assert!(raw_yaml.contains("WORKSPACE_DIR"));
        let reloaded = load_governance_policy(&pol_dir, &ws_str, "", &[]);
        assert_eq!(reloaded.execution_level, "smart");
        let ok2 = reloaded.evaluate(&ToolCallSpec::new(
            "Read",
            format!("{ws_str}/README.md"),
            "a1",
            "s1",
        ));
        assert_eq!(ok2.action, GovernanceAction::Allow);
    }
}
