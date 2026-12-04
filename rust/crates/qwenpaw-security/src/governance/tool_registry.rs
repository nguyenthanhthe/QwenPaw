//! Tool metadata registry (`ToolRegistry`) for governance Phase 0 evaluation.
//!
//! Mirrors `src/qwenpaw/governance/tool_registry.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde_json::Value;
use thiserror::Error;

use crate::shell_norm::{
    expand_user, is_anchored_path, is_windows_style_path, join_with_base, posix_normpath,
    windows_normpath_native,
};

/// Allowed governance tool types.
pub const ALLOWED_TOOL_TYPES: &[&str] = &["file", "network", "shell", "internal"];

/// Allowed governance default policies.
pub const ALLOWED_DEFAULT_POLICIES: &[&str] = &["allow", "ask", "deny", ""];

/// Raised when a governance policy identity would be reused unsafely.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct GovernanceRegistrationConflict(pub String);

/// Convert `snake_case` to `PascalCase`.
pub fn snake_to_pascal(name: &str) -> String {
    name.split('_')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(&chars.as_str().to_lowercase());
                    s
                }
            }
        })
        .collect()
}

/// Validate a governance `tool_type` string.
pub fn validate_tool_type(tool_type: &str) -> Result<&str, GovernanceRegistrationConflict> {
    if ALLOWED_TOOL_TYPES.contains(&tool_type) {
        Ok(tool_type)
    } else {
        Err(GovernanceRegistrationConflict(format!(
            "Invalid governance tool_type '{tool_type}'; expected one of {ALLOWED_TOOL_TYPES:?}"
        )))
    }
}

/// Validate and normalize a governance `default_policy` string.
pub fn validate_default_policy(
    default_policy: &str,
) -> Result<String, GovernanceRegistrationConflict> {
    let normalized = default_policy.trim().to_ascii_lowercase();
    if ALLOWED_DEFAULT_POLICIES.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(GovernanceRegistrationConflict(format!(
            "Invalid governance default_policy '{default_policy}'; expected allow, ask, deny, or empty"
        )))
    }
}

/// Single source of truth for tool metadata (type, target param, policy name mapping).
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    types: HashMap<String, String>,
    target_params: HashMap<String, String>,
    python_name_map: HashMap<String, String>,
    pattern_params: HashMap<String, String>,
    sandbox_required: HashMap<String, bool>,
    owners: HashMap<String, String>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a registry pre-populated with QwenPaw's built-in tools.
    pub fn with_builtins() -> Self {
        let mut r = Self::new();
        let builtins: &[(&str, &str, &str, &str, &str, bool)] = &[
            ("read_file", "Read", "file", "file_path", "", false),
            ("write_file", "Write", "file", "file_path", "", false),
            ("edit_file", "Edit", "file", "file_path", "", false),
            ("append_file", "Append", "file", "file_path", "", false),
            ("grep_search", "Grep", "file", "path", "", false),
            ("glob_search", "Glob", "file", "path", "pattern", false),
            ("view_image", "ViewImage", "file", "file_path", "", false),
            ("view_video", "ViewVideo", "file", "file_path", "", false),
            (
                "listen_audio",
                "ListenAudio",
                "file",
                "file_path",
                "",
                false,
            ),
            (
                "send_file_to_user",
                "SendFileToUser",
                "file",
                "file_path",
                "",
                false,
            ),
            (
                "desktop_screenshot",
                "DesktopScreenshot",
                "file",
                "path",
                "",
                false,
            ),
            (
                "execute_shell_command",
                "Bash",
                "shell",
                "command",
                "",
                false,
            ),
            ("run_code", "RunCode", "shell", "code", "", false),
            (
                "recall_history_python",
                "RecallHistoryPython",
                "shell",
                "source",
                "",
                true,
            ),
            ("web_search", "WebSearch", "network", "query", "", false),
            ("web_fetch", "WebFetch", "network", "url", "", false),
            ("browser_use", "Browser", "network", "url", "", false),
            (
                "memory_remember",
                "MemoryRemember",
                "network",
                "",
                "",
                false,
            ),
            (
                "get_current_time",
                "GetCurrentTime",
                "internal",
                "",
                "",
                false,
            ),
            (
                "set_user_timezone",
                "SetUserTimezone",
                "internal",
                "",
                "",
                false,
            ),
            ("run_tool_batch", "RunToolBatch", "internal", "", "", false),
            (
                "get_token_usage",
                "GetTokenUsage",
                "internal",
                "",
                "",
                false,
            ),
            ("list_agents", "ListAgents", "internal", "", "", false),
            (
                "chat_with_agent",
                "ChatWithAgent",
                "internal",
                "",
                "",
                false,
            ),
            (
                "submit_to_agent",
                "SubmitToAgent",
                "internal",
                "",
                "",
                false,
            ),
            (
                "check_agent_task",
                "CheckAgentTask",
                "internal",
                "",
                "",
                false,
            ),
            ("spawn_subagent", "SpawnSubagent", "internal", "", "", false),
            (
                "delegate_external_agent",
                "DelegateExternalAgent",
                "internal",
                "",
                "",
                false,
            ),
            (
                "recall_history",
                "RecallHistory",
                "internal",
                "op",
                "",
                false,
            ),
            ("memory_search", "MemorySearch", "internal", "", "", false),
            (
                "memory_list_tags",
                "MemoryListTags",
                "internal",
                "",
                "",
                false,
            ),
            ("recall_context", "RecallContext", "internal", "", "", false),
        ];

        for &(py_name, policy_name, ttype, target_param, pat_param, sandbox_req) in builtins {
            let _ = register_tool_governance(
                &mut r,
                py_name,
                ttype,
                target_param,
                policy_name,
                pat_param,
                sandbox_req,
                "builtin",
            );
        }
        r
    }

    pub fn register(
        &mut self,
        tool_name: impl Into<String>,
        tool_type: impl Into<String>,
        target_param: impl Into<String>,
        pattern_param: &str,
        sandbox_required: bool,
    ) {
        let name = tool_name.into();
        self.types.insert(name.clone(), tool_type.into());
        self.target_params.insert(name.clone(), target_param.into());
        if !pattern_param.is_empty() {
            self.pattern_params
                .insert(name.clone(), pattern_param.to_string());
        } else {
            self.pattern_params.remove(&name);
        }
        if sandbox_required {
            self.sandbox_required.insert(name, true);
        } else {
            self.sandbox_required.remove(&name);
        }
    }

    pub fn register_python_name(
        &mut self,
        python_name: impl Into<String>,
        policy_name: impl Into<String>,
    ) {
        self.python_name_map
            .insert(python_name.into(), policy_name.into());
    }

    pub fn set_owner(&mut self, python_name: impl Into<String>, owner: &str) {
        if !owner.is_empty() {
            self.owners.insert(python_name.into(), owner.to_string());
        }
    }

    pub fn get_owner(&self, python_name: &str) -> Option<&str> {
        self.owners.get(python_name).map(String::as_str)
    }

    pub fn unregister_python_tool(&mut self, python_name: &str) -> bool {
        let Some(pname) = self.python_name_map.remove(python_name) else {
            self.owners.remove(python_name);
            return false;
        };
        self.owners.remove(python_name);
        if !self.python_name_map.values().any(|v| v == &pname) {
            self.types.remove(&pname);
            self.target_params.remove(&pname);
            self.pattern_params.remove(&pname);
            self.sandbox_required.remove(&pname);
        }
        true
    }

    pub fn unregister_owner(&mut self, owner: &str) -> Vec<String> {
        if owner.is_empty() || owner == "builtin" {
            return Vec::new();
        }
        let names: Vec<String> = self
            .owners
            .iter()
            .filter(|(_, o)| o.as_str() == owner)
            .map(|(n, _)| n.clone())
            .collect();
        for n in &names {
            self.unregister_python_tool(n);
        }
        names
    }

    pub fn get_type(&self, tool_name: &str) -> &str {
        self.types
            .get(tool_name)
            .map(String::as_str)
            .unwrap_or("unknown")
    }

    pub fn get_target_param(&self, tool_name: &str) -> &str {
        self.target_params
            .get(tool_name)
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn get_pattern_param(&self, tool_name: &str) -> &str {
        self.pattern_params
            .get(tool_name)
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn get_mapped_policy_name(&self, python_name: &str) -> Option<&str> {
        self.python_name_map.get(python_name).map(String::as_str)
    }

    pub fn requires_sandbox(&self, tool_name: &str) -> bool {
        self.sandbox_required
            .get(tool_name)
            .copied()
            .unwrap_or(false)
    }

    pub fn python_to_policy_name(&self, python_name: &str) -> String {
        if let Some(mapped) = self.python_name_map.get(python_name) {
            return mapped.clone();
        }
        snake_to_pascal(python_name)
    }

    pub fn get_all_tool_names(&self) -> Vec<String> {
        self.types.keys().cloned().collect()
    }

    pub fn get_identity(&self, tool_name: &str) -> (String, String, String, bool) {
        (
            self.get_type(tool_name).to_string(),
            self.get_target_param(tool_name).to_string(),
            self.get_pattern_param(tool_name).to_string(),
            self.requires_sandbox(tool_name),
        )
    }

    /// Extract the target path/command from raw tool call arguments.
    pub fn extract_target(
        &self,
        tool_name: &str,
        input_data: &BTreeMap<String, Value>,
        workspace_dir: &str,
    ) -> String {
        let param = self.get_target_param(tool_name);
        if param.is_empty() {
            return String::new();
        }

        let mut path = match input_data.get(param) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };

        if !path.is_empty() {
            path = expand_user(&path);
        }

        if self.get_type(tool_name) == "file" && !workspace_dir.is_empty() {
            if path.is_empty() {
                path = workspace_dir.to_string();
            } else if !is_anchored_path(&path) {
                path = join_with_base(Path::new(workspace_dir), &path)
                    .to_string_lossy()
                    .into_owned();
            }
            path = if is_windows_style_path(&path) {
                windows_normpath_native(&path)
            } else {
                posix_normpath(&path)
            };
        }

        let pattern_param = self.get_pattern_param(tool_name);
        if !pattern_param.is_empty() {
            if let Some(pat_val) = input_data.get(pattern_param) {
                let pat = match pat_val {
                    Value::String(s) => s.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                if !pat.is_empty() {
                    if path.is_empty() {
                        path = pat;
                    } else if is_windows_style_path(&path) && !path.contains('/') {
                        path = format!("{}\\{}", path.trim_end_matches(['/', '\\']), pat);
                    } else {
                        path = format!("{}/{}", path.trim_end_matches(['/', '\\']), pat);
                    }
                }
            }
        }
        path
    }
}

/// Register one tool into `registry` enforcing ownership and identity conflict rules.
#[allow(clippy::too_many_arguments)]
pub fn register_tool_governance(
    registry: &mut ToolRegistry,
    python_name: &str,
    tool_type: &str,
    target_param: &str,
    policy_name: &str,
    pattern_param: &str,
    sandbox_required: bool,
    owner: &str,
) -> Result<String, GovernanceRegistrationConflict> {
    let tool_type = validate_tool_type(tool_type)?;
    let pname = if policy_name.is_empty() {
        snake_to_pascal(python_name)
    } else {
        policy_name.to_string()
    };

    let new_identity = (
        tool_type.to_string(),
        target_param.to_string(),
        pattern_param.to_string(),
        sandbox_required,
    );
    let existing_type = registry.get_type(&pname).to_string();
    let existing_map = registry
        .get_mapped_policy_name(python_name)
        .map(str::to_string);
    let existing_owner = registry.get_owner(python_name).unwrap_or("").to_string();

    if let Some(ref mapped) = existing_map {
        if mapped != &pname {
            return Err(GovernanceRegistrationConflict(format!(
                "Python tool '{python_name}' already maps to policy '{mapped}'; cannot remap to '{pname}'"
            )));
        }
    }

    if !existing_owner.is_empty()
        && !owner.is_empty()
        && existing_owner != owner
        && existing_map.is_some()
    {
        return Err(GovernanceRegistrationConflict(format!(
            "Python tool '{python_name}' is owned by '{existing_owner}'; refusing registration from '{owner}'"
        )));
    }

    if existing_type == "unknown" {
        registry.register(
            &pname,
            tool_type,
            target_param,
            pattern_param,
            sandbox_required,
        );
        registry.register_python_name(python_name, &pname);
        registry.set_owner(python_name, owner);
        return Ok(pname);
    }

    let existing_identity = registry.get_identity(&pname);

    if !owner.is_empty()
        && existing_owner == owner
        && existing_map.as_deref() == Some(pname.as_str())
        && existing_identity != new_identity
    {
        registry.register(
            &pname,
            tool_type,
            target_param,
            pattern_param,
            sandbox_required,
        );
        return Ok(pname);
    }

    if existing_identity != new_identity {
        return Err(GovernanceRegistrationConflict(format!(
            "Governance policy identity conflict for '{pname}': existing={existing_identity:?}, requested={new_identity:?}"
        )));
    }

    if existing_map.is_none() {
        return Err(GovernanceRegistrationConflict(format!(
            "Policy name '{pname}' is already registered; refusing to map additional python tool '{python_name}' onto it"
        )));
    }

    registry.set_owner(python_name, owner);
    Ok(pname)
}
