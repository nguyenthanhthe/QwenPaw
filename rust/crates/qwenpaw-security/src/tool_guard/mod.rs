//! Tool-call security guarding subsystem.
//!
//! Mirrors `src/qwenpaw/security/tool_guard/`.

#![forbid(unsafe_code)]

pub mod guardians;
pub mod models;
pub mod outbound_shell;
pub mod safety_checks;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use qwenpaw_types::constants::EnvVarLoader;
use serde_json::Value;

use crate::shell_norm::normalize_posix_line_continuations;

pub use guardians::{
    detect_shell_evasion, ensure_file_guard_paths, ensure_file_guard_paths_with,
    load_default_rules, load_rules_from_directory, load_rules_from_str, load_rules_from_yaml,
    FileGuardian, FilePathToolGuardian, GuardRule, GuardRuleSpec, RuleBasedToolGuardian,
    RuleGuardian, SharedSafetyToolGuardian, ShellEvasionGuardian, ToolGuardian,
    DEFAULT_SHELL_RULES_YAML, SHELL_EVASION_CHECK_NAMES,
};
pub use models::{
    format_channel_approval_body, format_findings_summary, ApprovalDecision, ApprovalScope,
    DestructiveKind, GuardFinding, GuardSeverity, GuardThreatCategory, ToolExecutionLevel,
    ToolGuardResult, TOOL_GUARD_DENIED_MARK,
};
pub use outbound_shell::{search_rule_pattern, PatternMatch};
pub use safety_checks::{
    blocked_command_patterns, classify_destructive_command, is_command_catastrophic,
    is_command_destructive, is_path_outside_boundary,
};

/// Default high-risk tools guarded when no explicit list is configured.
pub const DEFAULT_GUARDED_TOOLS: &[&str] = &[
    "execute_shell_command",
    "read_file",
    "write_file",
    "edit_file",
    "append_file",
    "send_file_to_user",
    "view_text_file",
    "write_text_file",
];

/// Default rule IDs that unconditionally auto-deny matched tool calls.
pub const DEFAULT_AUTO_DENIED_RULES: &[&str] = &["SAFETY_CHECKS_DESTRUCTIVE_COMMAND"];

const AUTO_DENY_OPT_OUT: &[&str] = &["none", "-", "off", "disable", "disabled"];

fn parse_guarded_tokens<I, S>(tokens: I) -> Option<HashSet<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let normalized: HashSet<String> = tokens
        .into_iter()
        .map(|s| s.as_ref().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if normalized.is_empty() {
        return Some(HashSet::new());
    }
    let lowered: HashSet<String> = normalized.iter().map(|s| s.to_ascii_lowercase()).collect();
    if lowered.contains("*") || lowered.contains("all") {
        return None;
    }
    if lowered
        .iter()
        .all(|t| matches!(t.as_str(), "none" | "off" | "false" | "0"))
    {
        return Some(HashSet::new());
    }
    Some(normalized)
}

/// Resolve the set of guarded tool names (`None` means guard all tools).
pub fn resolve_guarded_tools(user_defined: Option<&[String]>) -> Option<HashSet<String>> {
    if let Some(ud) = user_defined {
        return parse_guarded_tokens(ud);
    }
    let raw = EnvVarLoader::get_str("QWENPAW_TOOL_GUARD_TOOLS", "");
    if !raw.is_empty() {
        let lower = raw.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "*" | "all") {
            return None;
        }
        if matches!(lower.as_str(), "" | "none" | "off" | "false" | "0") {
            return Some(HashSet::new());
        }
        return parse_guarded_tokens(raw.split(','));
    }
    Some(
        DEFAULT_GUARDED_TOOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
}

/// Resolve the set of unconditionally denied tool names.
pub fn resolve_denied_tools(user_defined: Option<&[String]>) -> HashSet<String> {
    if let Some(ud) = user_defined {
        return ud.iter().cloned().collect();
    }
    let raw = EnvVarLoader::get_str("QWENPAW_TOOL_GUARD_DENIED_TOOLS", "");
    if !raw.is_empty() {
        return raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    HashSet::new()
}

/// Resolve rule IDs that unconditionally auto-deny matched tool calls.
pub fn resolve_auto_denied_rules(user_defined: Option<&[String]>) -> HashSet<String> {
    if let Some(ud) = user_defined {
        return ud
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let raw = EnvVarLoader::get_str("QWENPAW_TOOL_GUARD_AUTO_DENIED_RULES", "");
    if !raw.is_empty() {
        let tokens: HashSet<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !tokens.is_empty()
            && tokens
                .iter()
                .all(|t| AUTO_DENY_OPT_OUT.contains(&t.to_ascii_lowercase().as_str()))
        {
            return HashSet::new();
        }
        return tokens;
    }
    DEFAULT_AUTO_DENIED_RULES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Determine whether tool guarding is enabled from `QWENPAW_TOOL_GUARD_ENABLED`
/// (defaults to `true`).
pub fn is_guard_enabled_from_env() -> bool {
    let raw = EnvVarLoader::get_str("QWENPAW_TOOL_GUARD_ENABLED", "");
    if raw.is_empty() {
        return true;
    }
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

/// Orchestrates pre-tool-call security guarding across all registered guardians.
pub struct ToolGuardEngine {
    enabled: bool,
    guardians: Vec<Arc<dyn ToolGuardian>>,
    guarded_tools: Option<HashSet<String>>,
    denied_tools: HashSet<String>,
    auto_denied_rules: HashSet<String>,
}

impl std::fmt::Debug for ToolGuardEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolGuardEngine")
            .field("enabled", &self.enabled)
            .field("guardians", &self.guardian_names())
            .field("guarded_tools", &self.guarded_tools)
            .field("denied_tools", &self.denied_tools)
            .field("auto_denied_rules", &self.auto_denied_rules)
            .finish()
    }
}

impl Default for ToolGuardEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolGuardEngine {
    /// Construct a [`ToolGuardEngine`] with the default guardian suite:
    /// `SharedSafetyToolGuardian`, `FileGuardian`, `RuleGuardian`, `ShellEvasionGuardian`.
    pub fn new() -> Self {
        Self {
            enabled: is_guard_enabled_from_env(),
            guardians: Self::default_guardians(),
            guarded_tools: resolve_guarded_tools(None),
            denied_tools: resolve_denied_tools(None),
            auto_denied_rules: resolve_auto_denied_rules(None),
        }
    }

    /// Construct a [`ToolGuardEngine`] with explicit guardians and enabled state.
    pub fn with_guardians(guardians: Vec<Arc<dyn ToolGuardian>>, enabled: bool) -> Self {
        Self {
            enabled,
            guardians,
            guarded_tools: resolve_guarded_tools(None),
            denied_tools: resolve_denied_tools(None),
            auto_denied_rules: resolve_auto_denied_rules(None),
        }
    }

    /// Return the default ordered guardian stack matching `engine.py`.
    pub fn default_guardians() -> Vec<Arc<dyn ToolGuardian>> {
        vec![
            Arc::new(SharedSafetyToolGuardian::new()),
            Arc::new(FileGuardian::new()),
            Arc::new(RuleGuardian::new()),
            Arc::new(ShellEvasionGuardian::new()),
        ]
    }

    pub fn register_guardian(&mut self, guardian: Arc<dyn ToolGuardian>) {
        self.guardians.push(guardian);
    }

    pub fn unregister_guardian(&mut self, name: &str) -> bool {
        let before = self.guardians.len();
        self.guardians.retain(|g| g.name() != name);
        self.guardians.len() < before
    }

    pub fn guardian_names(&self) -> Vec<String> {
        self.guardians
            .iter()
            .map(|g| g.name().to_string())
            .collect()
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn guarded_tools(&self) -> Option<&HashSet<String>> {
        self.guarded_tools.as_ref()
    }

    pub fn set_guarded_tools(&mut self, tools: Option<HashSet<String>>) {
        self.guarded_tools = tools;
    }

    pub fn denied_tools(&self) -> &HashSet<String> {
        &self.denied_tools
    }

    pub fn set_denied_tools(&mut self, tools: HashSet<String>) {
        self.denied_tools = tools;
    }

    pub fn auto_denied_rules(&self) -> &HashSet<String> {
        &self.auto_denied_rules
    }

    pub fn set_auto_denied_rules(&mut self, rules: HashSet<String>) {
        self.auto_denied_rules = rules;
    }

    /// `true` when `tool_name` is unconditionally denied.
    pub fn is_denied(&self, tool_name: &str) -> bool {
        self.denied_tools.contains(tool_name)
    }

    /// `true` when `tool_name` falls within the guard scope.
    pub fn is_guarded(&self, tool_name: &str) -> bool {
        match &self.guarded_tools {
            None => true,
            Some(set) => set.contains(tool_name),
        }
    }

    /// `true` when `result` contains a finding whose `rule_id` is configured for auto-deny.
    pub fn should_auto_deny_result(&self, result: Option<&ToolGuardResult>) -> bool {
        let Some(res) = result else {
            return false;
        };
        if res.findings.is_empty() || self.auto_denied_rules.is_empty() {
            return false;
        }
        res.findings
            .iter()
            .any(|f| self.auto_denied_rules.contains(&f.rule_id))
    }

    /// Guard a tool call's parameters. Returns `None` when the engine is disabled.
    pub fn guard(
        &self,
        tool_name: &str,
        params: &BTreeMap<String, Value>,
        only_always_run: bool,
    ) -> Option<ToolGuardResult> {
        if !self.enabled {
            return None;
        }
        let started = Instant::now();
        let mut result = ToolGuardResult::new(tool_name, params.clone());

        // Normalize POSIX backslash-newline continuations before running guardians
        // while keeping `result.params` untouched for faithful logging.
        let normalized_params;
        let effective_params = if tool_name == "execute_shell_command" && !cfg!(windows) {
            if let Some(cmd) = params.get("command").and_then(Value::as_str) {
                let norm = normalize_posix_line_continuations(cmd);
                if norm != cmd {
                    let mut cloned = params.clone();
                    cloned.insert("command".to_string(), Value::String(norm));
                    normalized_params = cloned;
                    &normalized_params
                } else {
                    params
                }
            } else {
                params
            }
        } else {
            params
        };

        for guardian in &self.guardians {
            if only_always_run && !guardian.always_run() {
                continue;
            }
            let findings = guardian.guard(tool_name, effective_params);
            result.findings.extend(findings);
            result.guardians_used.push(guardian.name().to_string());
        }

        result.guard_duration_seconds = started.elapsed().as_secs_f64();
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn engine_guards_catastrophic_and_line_continuation_bypasses() {
        let engine = ToolGuardEngine::new();
        let mut params = BTreeMap::new();
        params.insert("command".to_string(), json!("r\\\nm -rf /"));
        let res = engine
            .guard("execute_shell_command", &params, false)
            .unwrap();
        assert!(!res.is_safe());
        assert_eq!(res.max_severity(), GuardSeverity::Critical);
        assert!(engine.should_auto_deny_result(Some(&res)));
        // Logged params preserve original unnormalized input
        assert_eq!(res.params["command"], "r\\\nm -rf /");
    }

    #[test]
    fn engine_only_always_run_and_disabled() {
        let mut engine = ToolGuardEngine::new();
        let mut params = BTreeMap::new();
        params.insert("command".to_string(), json!("sudo ls"));
        let full = engine
            .guard("execute_shell_command", &params, false)
            .unwrap();
        assert!(full
            .findings
            .iter()
            .any(|f| f.rule_id == "TOOL_CMD_PRIVILEGE_ESCALATION"));

        let always_only = engine
            .guard("execute_shell_command", &params, true)
            .unwrap();
        // RuleGuardian is not always_run; SharedSafety & FileGuardian are
        assert_eq!(
            always_only.guardians_used,
            vec!["shared_safety_tool_guardian", "file_path_tool_guardian"]
        );

        engine.set_enabled(false);
        assert!(engine
            .guard("execute_shell_command", &params, false)
            .is_none());
    }
}
