//! `ResourceGovernor` — policy evaluation, audit logging, dynamic rule persistence,
//! and sandbox configuration compilation.
//!
//! Mirrors `src/qwenpaw/governance/resource_governor.py` and sandbox config models
//! from `src/qwenpaw/sandbox/config.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use qwenpaw_types::constants::resolve_working_dir;
use qwenpaw_types::{QwenPawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::governance::audit::AuditLogger;
use crate::governance::policy::{
    load_governance_policy, parse_match, save_governance_policy, GovernanceAction,
    GovernanceDecision, GovernancePolicy, GovernanceRule, ToolCallSpec, DEFAULT_SANDBOX_DENY_PATHS,
    FILE_READ_TOOLS, FILE_WRITE_TOOLS,
};
use crate::shell_norm::{expand_user, expand_vars, posix_normpath, resolve_posix_realpath};

/// Platform sandbox isolation backend mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    Seatbelt,
    Bubblewrap,
    Landlock,
    Windows,
    None,
}

impl SandboxMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Seatbelt => "seatbelt",
            Self::Bubblewrap => "bubblewrap",
            Self::Landlock => "landlock",
            Self::Windows => "windows",
            Self::None => "none",
        }
    }
}

/// A single filesystem mount permission declaration for sandbox execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub path: String,
    #[serde(default)]
    pub writable: bool,
    #[serde(default = "default_true")]
    pub executable: bool,
}

fn default_true() -> bool {
    true
}

/// TCP port rule for sandbox network policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub port: u16,
    #[serde(default = "default_direction")]
    pub direction: String,
    #[serde(default = "default_true")]
    pub allow: bool,
}

fn default_direction() -> String {
    "connect".to_string()
}

/// Compiled sandbox constraint configuration attached to `SANDBOX_FALLBACK` decisions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    pub workspace_dir: String,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default = "default_true")]
    pub allow_read_all: bool,
    #[serde(default)]
    pub deny_paths: Vec<String>,
    #[serde(default)]
    pub network_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_ports: Option<Vec<PortRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u64>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_env_mode")]
    pub env_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_executable: Option<String>,
    #[serde(default)]
    pub platform_hints: BTreeMap<String, Value>,
}

fn default_timeout_secs() -> u64 {
    30
}
fn default_env_mode() -> String {
    "inject".to_string()
}

/// Platform sandbox capability summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapability {
    pub supported: bool,
    pub mode: SandboxMode,
    pub reason: String,
    #[serde(default)]
    pub landlock_abi_version: u32,
}

impl Default for SandboxCapability {
    fn default() -> Self {
        Self {
            supported: false,
            mode: SandboxMode::None,
            reason: "sandbox not probed".to_string(),
            landlock_abi_version: 0,
        }
    }
}

/// Core governance coordinator: policy evaluation, audit logging, dynamic rule
/// addition, and sandbox configuration compilation.
pub struct ResourceGovernor {
    workspace_dir: PathBuf,
    coding_project_dir: PathBuf,
    extra_project_dirs: Vec<PathBuf>,
    governance_dir: PathBuf,
    policy_dir: PathBuf,
    policy_lock: Mutex<()>,
    policy: Option<GovernancePolicy>,
    audit_logger: Option<Arc<AuditLogger>>,
    sandbox_globally_enabled: bool,
    sandbox_capability: SandboxCapability,
}

impl std::fmt::Debug for ResourceGovernor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceGovernor")
            .field("workspace_dir", &self.workspace_dir)
            .field("policy_dir", &self.policy_dir)
            .field("sandbox_globally_enabled", &self.sandbox_globally_enabled)
            .finish_non_exhaustive()
    }
}

impl ResourceGovernor {
    /// Create a new [`ResourceGovernor`] for `workspace_dir`.
    pub fn new(
        workspace_dir: impl Into<PathBuf>,
        governance_dir: Option<PathBuf>,
        coding_project_dir: Option<PathBuf>,
        extra_project_dirs: &[PathBuf],
    ) -> Self {
        let workspace_dir = workspace_dir.into();
        let coding_project_dir = coding_project_dir.unwrap_or_else(|| workspace_dir.clone());

        let mut seen = HashSet::new();
        seen.insert(dir_key(&workspace_dir));
        seen.insert(dir_key(&coding_project_dir));

        let mut extras = Vec::new();
        for raw in extra_project_dirs {
            let expanded = PathBuf::from(expand_user(&raw.to_string_lossy()));
            let key = dir_key(&expanded);
            if seen.insert(key) {
                extras.push(expanded);
            }
        }

        let governance_dir =
            governance_dir.unwrap_or_else(|| resolve_working_dir().join("governance"));

        let ws_resolved = resolve_posix_realpath(&workspace_dir)
            .unwrap_or_else(|_| workspace_dir.clone())
            .to_string_lossy()
            .into_owned();
        let digest = Sha256::digest(ws_resolved.as_bytes());
        let ws_hash = &hex::encode(digest)[..12];
        let ws_name = workspace_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "workspace".to_string());
        let policy_dir = governance_dir.join(format!("{ws_name}_{ws_hash}"));

        Self {
            workspace_dir,
            coding_project_dir,
            extra_project_dirs: extras,
            governance_dir,
            policy_dir,
            policy_lock: Mutex::new(()),
            policy: None,
            audit_logger: None,
            sandbox_globally_enabled: false,
            sandbox_capability: SandboxCapability::default(),
        }
    }

    /// Configure whether the global `security.sandbox_enabled` toggle is active.
    pub fn with_sandbox_enabled(mut self, enabled: bool) -> Self {
        self.sandbox_globally_enabled = enabled;
        self
    }

    /// Configure detected platform sandbox capabilities (without spawning probes).
    pub fn with_sandbox_capability(mut self, capability: SandboxCapability) -> Self {
        self.sandbox_capability = capability;
        self
    }

    /// Attach a shared [`AuditLogger`] instance.
    pub fn with_audit_logger(mut self, logger: Arc<AuditLogger>) -> Self {
        self.audit_logger = Some(logger);
        self
    }

    pub fn workspace_dir(&self) -> &Path {
        &self.workspace_dir
    }

    pub fn policy_dir(&self) -> &Path {
        &self.policy_dir
    }

    pub fn sandbox_available(&self) -> bool {
        self.sandbox_capability.supported
    }

    pub fn sandbox_capability(&self) -> &SandboxCapability {
        &self.sandbox_capability
    }

    pub fn sandbox_usable(&self) -> bool {
        self.sandbox_capability.supported && self.sandbox_globally_enabled
    }

    /// Load (or create) `policy.yaml`, persist defaults/migrations, and open `audit.db`.
    pub fn start(&mut self) -> Result<()> {
        let _guard = self.policy_lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.policy_dir)?;
        let ws_str = self.workspace_dir.to_string_lossy().into_owned();
        let cpd_str = self.coding_project_dir.to_string_lossy().into_owned();
        let extra_strs: Vec<String> = self
            .extra_project_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        let loaded = load_governance_policy(&self.policy_dir, &ws_str, &cpd_str, &extra_strs);
        let _ = save_governance_policy(&loaded, &self.policy_dir, &ws_str, &cpd_str);
        self.policy = Some(loaded);

        if self.audit_logger.is_none() {
            if let Ok(logger) = AuditLogger::open(Some(&self.governance_dir)) {
                self.audit_logger = Some(Arc::new(logger));
            }
        }
        Ok(())
    }

    /// Access the loaded [`GovernancePolicy`], returning an error if `start()` was not called.
    pub fn policy(&self) -> Result<&GovernancePolicy> {
        self.policy
            .as_ref()
            .ok_or_else(|| QwenPawError::AgentState("ResourceGovernor not started".to_string()))
    }

    /// Access the [`AuditLogger`] if initialized.
    pub fn audit_log(&self) -> Option<&Arc<AuditLogger>> {
        self.audit_logger.as_ref()
    }

    /// Evaluate policy for `tc_spec`, degrading `SANDBOX_FALLBACK` to `ALLOW`
    /// when sandbox is disabled/unavailable, or attaching a compiled [`SandboxConfig`].
    pub fn assert_policy(&self, tc_spec: &ToolCallSpec) -> Result<GovernanceDecision> {
        let policy = self.policy()?;
        let mut decision = policy.evaluate(tc_spec);

        if decision.action == GovernanceAction::SandboxFallback && !self.sandbox_usable() {
            let reason = if self.sandbox_available() {
                "sandbox disabled by config".to_string()
            } else {
                format!("sandbox unavailable ({})", self.sandbox_capability.reason)
            };
            decision = GovernanceDecision::new(
                GovernanceAction::Allow,
                format!("{reason}, running unsandboxed"),
            );
        }

        if decision.action == GovernanceAction::SandboxFallback {
            decision.sandbox_config = Some(self.compile_sandbox_config(tc_spec)?);
        }

        Ok(decision)
    }

    /// Record a governance decision to the SQLite audit log unless `audit_level == "none"`.
    pub fn audit(&self, tc_spec: &ToolCallSpec, decision: &GovernanceDecision) {
        if let Some(ref pol) = self.policy {
            if pol.audit_level == "none" {
                return;
            }
        }
        if let Some(ref logger) = self.audit_logger {
            logger.record(&self.workspace_dir.to_string_lossy(), tc_spec, decision);
        }
    }

    /// Compile a [`SandboxConfig`] from the current policy's `user_rules`,
    /// workspace/project directories, `DEFAULT_SANDBOX_DENY_PATHS`, and `env_blacklist`.
    pub fn compile_sandbox_config(&self, _tc_spec: &ToolCallSpec) -> Result<SandboxConfig> {
        let policy = self.policy()?;
        let ws = self.workspace_dir.to_string_lossy().into_owned();
        let mut mount_map: BTreeMap<String, bool> = BTreeMap::new();

        for rule in &policy.user_rules {
            let Ok((rule_tool, rule_pattern)) = parse_match(&rule.match_expr) else {
                continue;
            };
            let resolved = resolve_mount_path(rule_pattern, &ws);
            if resolved.is_empty() {
                continue;
            }
            if FILE_READ_TOOLS.contains(&rule_tool) {
                mount_map.entry(resolved).or_insert(false);
            } else if FILE_WRITE_TOOLS.contains(&rule_tool) {
                mount_map.insert(resolved, true);
            }
        }

        let mut mounts = vec![MountSpec {
            path: ws.clone(),
            writable: true,
            executable: true,
        }];
        for (path, writable) in mount_map {
            if path != ws {
                mounts.push(MountSpec {
                    path,
                    writable,
                    executable: true,
                });
            }
        }

        let cpd = self.coding_project_dir.to_string_lossy().into_owned();
        if !cpd.is_empty() && cpd != ws && !mounts.iter().any(|m| m.path == cpd) {
            mounts.push(MountSpec {
                path: cpd,
                writable: true,
                executable: true,
            });
        }
        for extra in &self.extra_project_dirs {
            let ep = extra.to_string_lossy().into_owned();
            if !ep.is_empty() && !mounts.iter().any(|m| m.path == ep) {
                mounts.push(MountSpec {
                    path: ep,
                    writable: true,
                    executable: true,
                });
            }
        }

        let env_vars = policy
            .env_blacklist
            .iter()
            .map(|k| (k.clone(), String::new()))
            .collect();

        Ok(SandboxConfig {
            mode: self.sandbox_capability.mode,
            workspace_dir: ws,
            mounts,
            allow_read_all: true,
            deny_paths: DEFAULT_SANDBOX_DENY_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            network_allow: vec!["*".to_string()],
            network_ports: None,
            max_processes: None,
            max_memory_mb: None,
            timeout_seconds: 60,
            env_vars,
            env_mode: "inject".to_string(),
            shell_executable: None,
            platform_hints: BTreeMap::new(),
        })
    }

    /// Dynamically prepend a user rule and persist `policy.yaml`.
    pub fn add_rule(&mut self, rule: GovernanceRule) -> Result<()> {
        let _guard = self.policy_lock.lock().unwrap_or_else(|e| e.into_inner());
        let ws_str = self.workspace_dir.to_string_lossy().into_owned();
        let cpd_str = self.coding_project_dir.to_string_lossy().into_owned();
        let extra_strs: Vec<String> = self
            .extra_project_dirs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        let mut policy = load_governance_policy(&self.policy_dir, &ws_str, &cpd_str, &extra_strs);
        policy.add_rule(rule);
        save_governance_policy(&policy, &self.policy_dir, &ws_str, &cpd_str)?;
        self.policy = Some(policy);
        Ok(())
    }

    /// Record a session-scoped ALLOW rule for an approved call unless it came
    /// from `builtin_rules` or has an empty `generalized_target`.
    pub fn add_approved_rule(
        &mut self,
        tc_spec: &ToolCallSpec,
        generalized_target: &str,
    ) -> Result<bool> {
        if self.is_builtin_ask(tc_spec) || generalized_target.is_empty() {
            return Ok(false);
        }
        let rule = GovernanceRule {
            match_expr: format!("{}({generalized_target})", tc_spec.tool_name),
            action: GovernanceAction::Allow,
            reason: "user approved".to_string(),
            grantee: if tc_spec.agent_id.is_empty() {
                "*".to_string()
            } else {
                tc_spec.agent_id.clone()
            },
            duration: "session".to_string(),
            session_id: if tc_spec.session_id.is_empty() {
                None
            } else {
                Some(tc_spec.session_id.clone())
            },
        };
        self.add_rule(rule)?;
        Ok(true)
    }

    /// Return `true` when `tc_spec`'s rule match originates from `builtin_rules`.
    pub fn is_builtin_ask(&self, tc_spec: &ToolCallSpec) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|p| p.evaluate_source(tc_spec) == "builtin_rules")
    }
}

fn dir_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let expanded = expand_user(&raw);
    let resolved = resolve_posix_realpath(Path::new(&expanded))
        .unwrap_or_else(|_| PathBuf::from(&expanded))
        .to_string_lossy()
        .into_owned();
    if cfg!(windows) || cfg!(target_os = "macos") {
        resolved.to_ascii_lowercase()
    } else {
        resolved
    }
}

fn resolve_mount_path(pattern: &str, workspace_dir: &str) -> String {
    let trimmed = pattern.trim_end_matches('*').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return String::new();
    }
    let replaced = if trimmed.contains("WORKSPACE_DIR") {
        trimmed.replace("WORKSPACE_DIR", workspace_dir)
    } else {
        trimmed.to_string()
    };
    let expanded = expand_user(&expand_vars(&replaced));
    let abs = if Path::new(&expanded).is_absolute() {
        expanded
    } else {
        format!("{}/{}", workspace_dir.trim_end_matches('/'), expanded)
    };
    posix_normpath(&abs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_governor_end_to_end_evaluation_audit_and_approved_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("myproj");
        let gov_dir = tmp.path().join("gov");
        fs::create_dir_all(&ws).unwrap();

        let mut gov = ResourceGovernor::new(&ws, Some(gov_dir), None, &[])
            .with_sandbox_enabled(true)
            .with_sandbox_capability(SandboxCapability {
                supported: true,
                mode: SandboxMode::Bubblewrap,
                reason: "test sandbox".to_string(),
                landlock_abi_version: 0,
            });
        gov.start().unwrap();

        // Benign shell command routes to SANDBOX_FALLBACK with compiled SandboxConfig
        let tc = ToolCallSpec::new("Bash", "git status", "agent-1", "sess-1");
        let dec = gov.assert_policy(&tc).unwrap();
        assert_eq!(dec.action, GovernanceAction::SandboxFallback);
        let sb = dec.sandbox_config.as_ref().unwrap();
        assert_eq!(sb.mode, SandboxMode::Bubblewrap);
        assert!(sb
            .mounts
            .iter()
            .any(|m| m.path == ws.to_string_lossy() && m.writable));

        // Audit persists decision
        gov.audit(&tc, &dec);
        assert_eq!(gov.audit_log().unwrap().count(), 1);

        // User approves `git *` for session
        assert!(gov.add_approved_rule(&tc, "git *").unwrap());
        let dec2 = gov.assert_policy(&tc).unwrap();
        assert_eq!(dec2.action, GovernanceAction::Allow);
        assert_eq!(dec2.source, "user_rules");

        // Different session does NOT inherit session-scoped rule
        let other_sess = ToolCallSpec::new("Bash", "git status", "agent-1", "sess-2");
        let dec3 = gov.assert_policy(&other_sess).unwrap();
        assert_eq!(dec3.action, GovernanceAction::SandboxFallback);

        // Builtin ASK (.env) cannot be turned into an approved allow rule
        let env_tc = ToolCallSpec::new(
            "Read",
            format!("{}/.env", ws.display()),
            "agent-1",
            "sess-1",
        );
        assert!(gov.is_builtin_ask(&env_tc));
        assert!(!gov.add_approved_rule(&env_tc, &env_tc.target).unwrap());
    }
}
