//! Sandbox isolation policy, path boundary enforcement, environment scrubbing,
//! and bubblewrap argv construction.
//!
//! Mirrors `src/qwenpaw/sandbox/config.py`, `bubblewrap_sandbox.py`, and
//! `runtime_boundary.py`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::normalize_posix_line_continuations;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Shared remediation hint when domain-level network filtering is requested.
pub const NETWORK_DOMAIN_HINT: &str =
    "Domain-level filtering is unavailable on every backend; all network access is ALLOWED.";

/// Sandbox isolation mode matching `src/qwenpaw/sandbox/config.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// No isolation, direct execution.
    #[default]
    None,
    /// Auto-select the strongest available platform sandbox.
    Auto,
    /// Linux bubblewrap mount/user/PID namespace isolation.
    Bubblewrap,
    /// Linux Landlock LSM isolation.
    #[serde(alias = "landlock")]
    LinuxLandlock,
    /// macOS Seatbelt (`sandbox-exec`) isolation.
    #[serde(alias = "seatbelt")]
    MacosSeatbelt,
    /// Windows native (AppContainer / WRITE_RESTRICTED token) isolation.
    #[serde(alias = "windows")]
    WindowsAppContainer,
}

fn default_true() -> bool {
    true
}

fn default_connect() -> String {
    "connect".to_string()
}

fn default_timeout_seconds() -> u64 {
    30
}

fn default_env_mode() -> String {
    "inject".to_string()
}

/// A single filesystem mount permission declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub path: PathBuf,
    #[serde(default)]
    pub writable: bool,
    #[serde(default = "default_true")]
    pub executable: bool,
}

impl MountSpec {
    pub fn read_only(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            writable: false,
            executable: true,
        }
    }

    pub fn read_write(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            writable: true,
            executable: true,
        }
    }
}

/// TCP port-level network rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub port: u16,
    #[serde(default = "default_connect")]
    pub direction: String,
    #[serde(default = "default_true")]
    pub allow: bool,
}

/// Complete sandbox constraint policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    #[serde(default)]
    pub mode: SandboxMode,
    pub workspace_dir: PathBuf,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default = "default_true")]
    pub allow_read_all: bool,
    #[serde(default)]
    pub deny_paths: Vec<PathBuf>,
    #[serde(default)]
    pub network_allow: Vec<String>,
    #[serde(default)]
    pub network_ports: Vec<PortRule>,
    #[serde(default)]
    pub max_processes: Option<u32>,
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default = "default_env_mode")]
    pub env_mode: String,
    #[serde(default)]
    pub shell_executable: Option<String>,
}

impl SandboxPolicy {
    /// Construct a policy with `SandboxMode::Auto` and sensible defaults.
    pub fn new(workspace_dir: impl Into<PathBuf>) -> Self {
        Self {
            mode: SandboxMode::Auto,
            workspace_dir: workspace_dir.into(),
            mounts: Vec::new(),
            allow_read_all: true,
            deny_paths: Vec::new(),
            network_allow: Vec::new(),
            network_ports: Vec::new(),
            max_processes: None,
            max_memory_mb: None,
            timeout_seconds: default_timeout_seconds(),
            env_vars: BTreeMap::new(),
            env_mode: default_env_mode(),
            shell_executable: None,
        }
    }

    /// Construct a policy with sandboxing disabled (`SandboxMode::None`).
    pub fn disabled(workspace_dir: impl Into<PathBuf>) -> Self {
        let mut policy = Self::new(workspace_dir);
        policy.mode = SandboxMode::None;
        policy
    }

    /// Whether `network_allow` asks for block-all (`[]`) or all-open (`["*"]`).
    pub fn network_allow_is_absolute(&self) -> bool {
        self.network_allow.is_empty() || self.network_allow.iter().any(|d| d == "*")
    }

    /// Return any configured workspace, mount, or deny paths that are volume roots.
    pub fn volume_root_paths(&self) -> Vec<PathBuf> {
        volume_root_paths(self)
    }

    /// Return configured mount paths that currently do not exist on disk.
    pub fn missing_mount_paths(&self) -> Vec<PathBuf> {
        self.mounts
            .iter()
            .filter(|m| !expand_tilde(&m.path).exists())
            .map(|m| m.path.clone())
            .collect()
    }
}

/// Platform sandbox capability status report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatus {
    pub supported: bool,
    pub mode: SandboxMode,
    pub effective_mode: SandboxMode,
    pub reason: String,
    pub bwrap_path: Option<PathBuf>,
    pub landlock_abi_version: u32,
    pub runtime_boundary_inherited: bool,
}

/// Extension hook allowing higher layers (e.g. `qwenpaw-security::ToolGuardEngine`)
/// to enforce command-level security policies before process launch without
/// introducing a circular crate dependency.
pub trait CommandPolicyHook: Send + Sync {
    /// Return `Ok(())` to permit execution or `Err(QwenPawError::SandboxViolation(..))`
    /// to block it.
    fn check_command(&self, program: &str, args: &[String], cwd: Option<&Path>) -> Result<()>;
}

/// Default no-op command policy hook.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCommandPolicyHook;

impl CommandPolicyHook for NoopCommandPolicyHook {
    fn check_command(&self, _program: &str, _args: &[String], _cwd: Option<&Path>) -> Result<()> {
        Ok(())
    }
}

fn expand_tilde_with_home(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(home_dir) = home {
        if text == "~" {
            return home_dir.to_path_buf();
        }
        if let Some(rest) = text.strip_prefix("~/").or_else(|| text.strip_prefix("~\\")) {
            return if rest.is_empty() {
                home_dir.to_path_buf()
            } else {
                home_dir.join(rest)
            };
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
fn expand_tilde_with<F>(path: &Path, lookup: F, windows: bool) -> PathBuf
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    if text == "~" || text.starts_with("~/") || text.starts_with("~\\") {
        let home = qwenpaw_types::resolve_home_dir_with(lookup, windows);
        return expand_tilde_with_home(path, home.as_deref());
    }
    path.to_path_buf()
}

/// Expand a leading `~`, `~/`, or `~\` using [`qwenpaw_types::current_home_dir`].
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    if text == "~" || text.starts_with("~/") || text.starts_with("~\\") {
        let home = qwenpaw_types::current_home_dir();
        return expand_tilde_with_home(path, home.as_deref());
    }
    path.to_path_buf()
}

/// Lexically normalize a path (resolving `.` and `..`) and canonicalize the
/// deepest existing ancestor so symlinks cannot bypass boundary checks.
pub fn normalize_path(path: &Path) -> PathBuf {
    let expanded = expand_tilde(path);
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(expanded)
    };

    // Walk up until we find an existing ancestor that can be canonicalized,
    // preserving trailing non-existent components.
    let mut existing = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let base = loop {
        if let Ok(canon) = std::fs::canonicalize(existing) {
            break canon;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                existing = parent;
            }
            _ => break lexical_normalize(&abs),
        }
    };

    let mut combined = base;
    for part in tail.into_iter().rev() {
        combined.push(part);
    }
    lexical_normalize(&combined)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Whether `path` names a filesystem or volume root (e.g. `/` or `C:\`).
pub fn is_volume_root(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    let normalized = lexical_normalize(&if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    });
    normalized.parent().is_none()
}

/// Return all configured paths in `policy` that resolve to a volume root.
pub fn volume_root_paths(policy: &SandboxPolicy) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if is_volume_root(&policy.workspace_dir) {
        found.push(policy.workspace_dir.clone());
    }
    for mount in &policy.mounts {
        if is_volume_root(&mount.path) {
            found.push(mount.path.clone());
        }
    }
    for deny in &policy.deny_paths {
        let expanded = expand_tilde(deny);
        if is_volume_root(&expanded) {
            found.push(expanded);
        }
    }
    found
}

#[cfg(any(windows, test))]
fn append_windows_ext(path: &Path, ext: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".");
    os.push(ext);
    PathBuf::from(os)
}

/// Locate an executable file on `PATH` using pure filesystem inspection.
pub fn find_on_path(binary: &str) -> Option<PathBuf> {
    let candidate = Path::new(binary);
    if candidate.components().count() > 1 {
        return is_executable_file(candidate).then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(binary);
        if is_executable_file(&full) {
            return Some(full);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = append_windows_ext(&full, ext);
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Scrub internal runtime authentication and shutdown secrets from an environment map.
///
/// Mirrors `src/qwenpaw/services/terminal.py:81-83`: runtime tokens must never
/// be inherited by user shells or sandboxed commands.
pub fn scrub_runtime_env(env: &mut BTreeMap<String, String>) {
    env.retain(|key, _| !key.starts_with("QWENPAW_RUNTIME_") && !key.contains("SHUTDOWN_TOKEN"));
}

/// Verify whether this process is running inside an inherited Linux Local runtime boundary.
///
/// Pure-Rust mirror of `src/qwenpaw/sandbox/runtime_boundary.py`.
pub fn has_runtime_boundary(runtime_id: &str) -> bool {
    if runtime_id.is_empty() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        check_linux_boundary(runtime_id).unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn check_linux_boundary(runtime_id: &str) -> Option<bool> {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    let lines: Vec<&str> = uid_map.lines().collect();
    if lines.len() != 1 || lines[0].split_whitespace().last() != Some("1") {
        return Some(false);
    }
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let cap_eff_line = status.lines().find(|l| l.starts_with("CapEff:"))?;
    let cap_hex = cap_eff_line.split_whitespace().nth(1)?;
    let cap_val = u64::from_str_radix(cap_hex, 16).ok()?;
    if cap_val != 0 {
        return Some(false);
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut root_source: Option<PathBuf> = None;
    for line in mountinfo.lines() {
        let Some((fields, _fs)) = line.split_once(" - ") else {
            continue;
        };
        let parts: Vec<&str> = fields.split_whitespace().collect();
        if parts.len() >= 5 && parts[4] == "/" {
            root_source = Some(PathBuf::from(parts[3]));
            break;
        }
    }
    let root = root_source?;
    let name_ok = root.file_name().and_then(|s| s.to_str()) == Some("filesystem");
    let parent_ok = root
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        == Some(runtime_id);
    Some(name_ok && parent_ok)
}

fn inherits_runtime_boundary() -> bool {
    let provisioner = std::env::var("QWENPAW_RUNTIME_PROVISIONER").unwrap_or_default();
    let runtime_id = std::env::var("QWENPAW_RUNTIME_ID").unwrap_or_default();
    let token = std::env::var("QWENPAW_RUNTIME_INTERNAL_TOKEN").unwrap_or_default();
    provisioner == "local"
        && !runtime_id.is_empty()
        && !token.is_empty()
        && has_runtime_boundary(&runtime_id)
}

/// Probe current platform sandbox support without invoking forbidden process APIs.
pub fn probe_sandbox_status() -> SandboxStatus {
    let bwrap_path = find_on_path("bwrap");
    if inherits_runtime_boundary() {
        let mode = if cfg!(target_os = "macos") {
            SandboxMode::MacosSeatbelt
        } else if cfg!(target_os = "windows") {
            SandboxMode::WindowsAppContainer
        } else {
            SandboxMode::Bubblewrap
        };
        return SandboxStatus {
            supported: true,
            mode,
            effective_mode: mode,
            reason: "OS sandbox inherited from the Local runtime".to_string(),
            bwrap_path,
            landlock_abi_version: 0,
            runtime_boundary_inherited: true,
        };
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(ref bwrap) = bwrap_path {
            return SandboxStatus {
                supported: true,
                mode: SandboxMode::Bubblewrap,
                effective_mode: SandboxMode::Bubblewrap,
                reason: format!("bubblewrap available at {}", bwrap.display()),
                bwrap_path: Some(bwrap.clone()),
                landlock_abi_version: 0,
                runtime_boundary_inherited: false,
            };
        }
        let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if lsm.split(',').any(|entry| entry.trim() == "landlock") {
            return SandboxStatus {
                supported: true,
                mode: SandboxMode::LinuxLandlock,
                effective_mode: SandboxMode::LinuxLandlock,
                reason: "Linux Landlock LSM active".to_string(),
                bwrap_path: None,
                landlock_abi_version: 1,
                runtime_boundary_inherited: false,
            };
        }
        SandboxStatus {
            supported: false,
            mode: SandboxMode::None,
            effective_mode: SandboxMode::None,
            reason: "Neither bwrap nor Landlock LSM detected".to_string(),
            bwrap_path: None,
            landlock_abi_version: 0,
            runtime_boundary_inherited: false,
        }
    }

    #[cfg(target_os = "macos")]
    {
        if find_on_path("sandbox-exec").is_some() {
            SandboxStatus {
                supported: true,
                mode: SandboxMode::MacosSeatbelt,
                effective_mode: SandboxMode::MacosSeatbelt,
                reason: "sandbox-exec available".to_string(),
                bwrap_path: None,
                landlock_abi_version: 0,
                runtime_boundary_inherited: false,
            }
        } else {
            SandboxStatus {
                supported: false,
                mode: SandboxMode::None,
                effective_mode: SandboxMode::None,
                reason: "sandbox-exec not found".to_string(),
                bwrap_path: None,
                landlock_abi_version: 0,
                runtime_boundary_inherited: false,
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        SandboxStatus {
            supported: true,
            mode: SandboxMode::WindowsAppContainer,
            effective_mode: SandboxMode::WindowsAppContainer,
            reason: "Windows sandbox mode configured".to_string(),
            bwrap_path: None,
            landlock_abi_version: 0,
            runtime_boundary_inherited: false,
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxStatus {
            supported: false,
            mode: SandboxMode::None,
            effective_mode: SandboxMode::None,
            reason: "Unsupported platform".to_string(),
            bwrap_path: None,
            landlock_abi_version: 0,
            runtime_boundary_inherited: false,
        }
    }
}

/// Detect sandbox permission denial messages in process output.
pub fn detect_sandbox_violation(exit_code: i32, output: &str) -> Option<String> {
    if exit_code == 0 {
        return None;
    }
    static VIOLATION_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = VIOLATION_RE.get_or_init(|| {
        Regex::new(r"(?im)\bPermission denied\b|^bwrap:\s|\bOperation not permitted\b|\bEACCES\b")
            .ok()
    });
    if re.as_ref().is_some_and(|r| r.is_match(output)) {
        let trimmed = output.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Build the full `bwrap` argv list for executing `(program, args)` under `policy`.
///
/// Mirrors `src/qwenpaw/sandbox/bubblewrap_sandbox.py:_build_bwrap_args`.
pub fn build_bwrap_args(
    policy: &SandboxPolicy,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
) -> Vec<String> {
    let mut bwrap = vec!["--new-session".to_string(), "--die-with-parent".to_string()];

    if policy.allow_read_all {
        bwrap.extend(["--ro-bind".into(), "/".into(), "/".into()]);
    } else {
        bwrap.extend(["--tmpfs".into(), "/".into()]);
        for sys_path in [
            "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/run",
        ] {
            if Path::new(sys_path).exists() {
                bwrap.extend(["--ro-bind".into(), sys_path.into(), sys_path.into()]);
            }
        }
        for mount in &policy.mounts {
            let expanded = expand_tilde(&mount.path);
            if !mount.writable && expanded.exists() {
                let s = expanded.to_string_lossy().into_owned();
                bwrap.extend(["--ro-bind".into(), s.clone(), s]);
            }
        }
    }

    bwrap.extend(["--dev".into(), "/dev".into()]);

    for always_rw in ["/tmp", "/dev/shm"] {
        if Path::new(always_rw).exists() {
            bwrap.extend(["--bind".into(), always_rw.into(), always_rw.into()]);
        }
    }

    let workspace = expand_tilde(&policy.workspace_dir);
    if workspace.exists() && !is_volume_root(&workspace) {
        let ws = workspace.to_string_lossy().into_owned();
        bwrap.extend(["--bind".into(), ws.clone(), ws]);
    }

    for mount in &policy.mounts {
        let expanded = expand_tilde(&mount.path);
        if mount.writable && expanded.exists() && !is_volume_root(&expanded) {
            let s = expanded.to_string_lossy().into_owned();
            bwrap.extend(["--bind".into(), s.clone(), s]);
        }
    }

    for deny in &policy.deny_paths {
        let expanded = expand_tilde(deny);
        if expanded.exists() && !is_volume_root(&expanded) {
            let s = expanded.to_string_lossy().into_owned();
            if expanded.is_dir() {
                bwrap.extend(["--tmpfs".into(), s]);
            } else {
                bwrap.extend(["--ro-bind".into(), "/dev/null".into(), s]);
            }
        }
    }

    bwrap.extend([
        "--unshare-user".into(),
        "--uid".into(),
        "0".into(),
        "--gid".into(),
        "0".into(),
        "--unshare-pid".into(),
        "--proc".into(),
        "/proc".into(),
    ]);

    if let Some(dir) = cwd {
        let expanded = expand_tilde(dir);
        if expanded.is_dir() {
            bwrap.extend(["--chdir".into(), expanded.to_string_lossy().into_owned()]);
        }
    }

    bwrap.push("--".into());
    bwrap.push(program.to_string());
    bwrap.extend(args.iter().cloned());
    bwrap
}

/// Pure-Rust sandbox policy checker enforcing `deny_paths`, `workspace_dir`
/// boundaries, mount read/write/execute flags, environment scrubbing, and
/// pluggable command policy hooks.
#[derive(Clone)]
pub struct SandboxChecker {
    policy: SandboxPolicy,
    normalized_workspace: PathBuf,
    normalized_deny_paths: Vec<PathBuf>,
    normalized_mounts: Vec<(PathBuf, bool, bool)>,
    command_hook: Option<Arc<dyn CommandPolicyHook>>,
}

impl std::fmt::Debug for SandboxChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxChecker")
            .field("policy", &self.policy)
            .field("has_command_hook", &self.command_hook.is_some())
            .finish()
    }
}

impl SandboxChecker {
    /// Construct a checker from `policy`.
    pub fn new(policy: SandboxPolicy) -> Self {
        let normalized_workspace = normalize_path(&policy.workspace_dir);
        let normalized_deny_paths = policy
            .deny_paths
            .iter()
            .map(|p| normalize_path(p))
            .collect();
        let normalized_mounts = policy
            .mounts
            .iter()
            .map(|m| (normalize_path(&m.path), m.writable, m.executable))
            .collect();
        Self {
            policy,
            normalized_workspace,
            normalized_deny_paths,
            normalized_mounts,
            command_hook: None,
        }
    }

    /// Attach a custom `CommandPolicyHook` (such as `ToolGuardEngine`).
    pub fn with_command_hook(mut self, hook: Arc<dyn CommandPolicyHook>) -> Self {
        self.command_hook = Some(hook);
        self
    }

    /// Access the underlying `SandboxPolicy`.
    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// Return `true` if `path` falls within any configured `deny_paths`.
    pub fn is_path_denied(&self, path: &Path) -> bool {
        let target = normalize_path(path);
        self.normalized_deny_paths
            .iter()
            .any(|denied| target == *denied || target.starts_with(denied))
    }

    /// Return `true` if `path` falls inside `workspace_dir`.
    pub fn is_within_workspace(&self, path: &Path) -> bool {
        let target = normalize_path(path);
        target == self.normalized_workspace || target.starts_with(&self.normalized_workspace)
    }

    /// Validate that reading `path` is permitted under this policy.
    pub fn check_read_path(&self, path: &Path) -> Result<PathBuf> {
        let target = normalize_path(path);
        if self.is_path_denied(&target) {
            return Err(QwenPawError::SandboxViolation(format!(
                "read access denied by policy: {}",
                target.display()
            )));
        }
        if self.policy.allow_read_all || self.is_within_workspace(&target) {
            return Ok(target);
        }
        let allowed_by_mount = self
            .normalized_mounts
            .iter()
            .any(|(m, _, _)| target == *m || target.starts_with(m));
        if allowed_by_mount {
            Ok(target)
        } else {
            Err(QwenPawError::SandboxViolation(format!(
                "read access outside workspace and mounts: {}",
                target.display()
            )))
        }
    }

    /// Validate that writing to `path` is permitted under this policy.
    pub fn check_write_path(&self, path: &Path) -> Result<PathBuf> {
        let target = normalize_path(path);
        if self.is_path_denied(&target) {
            return Err(QwenPawError::SandboxViolation(format!(
                "write access denied by policy: {}",
                target.display()
            )));
        }
        if self.is_within_workspace(&target) {
            return Ok(target);
        }
        let allowed_by_mount = self
            .normalized_mounts
            .iter()
            .any(|(m, writable, _)| *writable && (target == *m || target.starts_with(m)));
        if allowed_by_mount {
            Ok(target)
        } else {
            Err(QwenPawError::SandboxViolation(format!(
                "write access outside writable workspace/mounts: {}",
                target.display()
            )))
        }
    }

    /// Validate that executing `path` is permitted under mount executable flags and deny paths.
    pub fn check_execute_path(&self, path: &Path) -> Result<PathBuf> {
        let target = normalize_path(path);
        if self.is_path_denied(&target) {
            return Err(QwenPawError::SandboxViolation(format!(
                "execute access denied by policy: {}",
                target.display()
            )));
        }
        // Most-specific matching mount determines executable permission.
        let best_mount = self
            .normalized_mounts
            .iter()
            .filter(|(m, _, _)| target == *m || target.starts_with(m))
            .max_by_key(|(m, _, _)| m.as_os_str().len());
        if let Some((mount_path, _, executable)) = best_mount {
            if !executable {
                return Err(QwenPawError::SandboxViolation(format!(
                    "execution denied on non-executable mount {}: {}",
                    mount_path.display(),
                    target.display()
                )));
            }
        }
        Ok(target)
    }

    /// Validate configured mounts for safety (rejects volume roots).
    pub fn validate_mounts(&self) -> Result<()> {
        let roots = self.policy.volume_root_paths();
        if !roots.is_empty() {
            let joined = roots
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(QwenPawError::SandboxViolation(format!(
                "volume root path cannot be sandboxed: {joined}"
            )));
        }
        Ok(())
    }

    /// Check command execution against `deny_paths`, working directory policy,
    /// and any attached `CommandPolicyHook`.
    pub fn check_command(&self, program: &str, args: &[String], cwd: Option<&Path>) -> Result<()> {
        if let Some(dir) = cwd {
            let target = normalize_path(dir);
            if self.is_path_denied(&target) {
                return Err(QwenPawError::SandboxViolation(format!(
                    "working directory denied by policy: {}",
                    target.display()
                )));
            }
        }

        let program_path = Path::new(program);
        if program_path.components().count() > 1 {
            self.check_execute_path(program_path)?;
        }

        let normalized_args: Vec<String> = args
            .iter()
            .map(|a| normalize_posix_line_continuations(a))
            .collect();

        if let Some(ref hook) = self.command_hook {
            hook.check_command(program, &normalized_args, cwd)?;
        }
        Ok(())
    }

    /// Build a scrubbed child environment map honoring `env_mode` (`"inject"` or `"allowlist"`).
    pub fn build_environment(
        &self,
        host_env: &BTreeMap<String, String>,
        overrides: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut env = if self.policy.env_mode == "allowlist" {
            const SAFE_KEYS: &[&str] = &[
                "PATH",
                "HOME",
                "LANG",
                "LC_ALL",
                "TERM",
                "COLORTERM",
                "TMPDIR",
            ];
            #[cfg(windows)]
            const WINDOWS_SAFE_KEYS: &[&str] = &[
                "SYSTEMROOT",
                "COMSPEC",
                "USERPROFILE",
                "TEMP",
                "TMP",
                "PATHEXT",
                "WINDIR",
                "APPDATA",
                "LOCALAPPDATA",
                "HOMEDRIVE",
                "HOMEPATH",
            ];

            let mut filtered = BTreeMap::new();
            #[cfg(not(windows))]
            for safe_key in SAFE_KEYS {
                if let Some(val) = host_env.get(*safe_key) {
                    filtered.insert((*safe_key).to_string(), val.clone());
                }
            }
            #[cfg(windows)]
            for (key, val) in host_env {
                if SAFE_KEYS
                    .iter()
                    .chain(WINDOWS_SAFE_KEYS.iter())
                    .any(|safe_key| key.eq_ignore_ascii_case(safe_key))
                {
                    filtered.insert(key.clone(), val.clone());
                }
            }
            filtered
        } else {
            host_env.clone()
        };

        scrub_runtime_env(&mut env);
        for (k, v) in &self.policy.env_vars {
            env.insert(k.clone(), v.clone());
        }
        for (k, v) in overrides {
            env.insert(k.clone(), v.clone());
        }
        scrub_runtime_env(&mut env);
        env
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_paths_and_workspace_boundaries() {
        let tmp = std::env::temp_dir().join(format!("qp-sandbox-policy-{}", uuid::Uuid::new_v4()));
        let ws = tmp.join("ws");
        let secret = ws.join("secrets");
        let ro_dir = tmp.join("ro");
        let noexec_dir = tmp.join("noexec");
        let _ = std::fs::create_dir_all(&secret);
        let _ = std::fs::create_dir_all(&ro_dir);
        let _ = std::fs::create_dir_all(&noexec_dir);

        let mut policy = SandboxPolicy::new(&ws);
        policy.allow_read_all = false;
        policy.deny_paths = vec![secret.clone()];
        policy.mounts = vec![
            MountSpec::read_only(&ro_dir),
            MountSpec {
                path: noexec_dir.clone(),
                writable: true,
                executable: false,
            },
        ];

        let checker = SandboxChecker::new(policy);
        assert!(checker.is_within_workspace(&ws.join("main.rs")));
        assert!(checker.check_write_path(&ws.join("main.rs")).is_ok());
        assert!(checker.is_path_denied(&secret.join("key.pem")));
        assert!(checker.check_read_path(&secret.join("key.pem")).is_err());
        assert!(checker.check_write_path(&secret.join("key.pem")).is_err());
        assert!(checker.check_read_path(&ro_dir.join("data.txt")).is_ok());
        assert!(checker.check_write_path(&ro_dir.join("data.txt")).is_err());
        assert!(checker.check_write_path(&noexec_dir.join("a.sh")).is_ok());
        assert!(checker
            .check_execute_path(&noexec_dir.join("a.sh"))
            .is_err());
        assert!(checker.check_read_path(&tmp.join("outside.txt")).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn volume_root_and_env_scrubbing() {
        assert!(is_volume_root(Path::new("/")));
        assert!(!is_volume_root(Path::new("/tmp")));

        let mut policy = SandboxPolicy::new("/tmp/ws");
        policy.env_mode = "allowlist".into();
        policy.env_vars.insert("CUSTOM_VAR".into(), "ok".into());
        let checker = SandboxChecker::new(policy);

        let mut host = BTreeMap::new();
        host.insert("PATH".into(), "/usr/bin".into());
        host.insert("SECRET_API_KEY".into(), "leaked".into());
        host.insert("QWENPAW_RUNTIME_INTERNAL_TOKEN".into(), "secret".into());
        host.insert("APP_SHUTDOWN_TOKEN".into(), "secret2".into());

        let mut overrides = BTreeMap::new();
        overrides.insert("QWENPAW_RUNTIME_ID".into(), "must-strip".into());
        overrides.insert("USER_VAR".into(), "kept".into());

        let out = checker.build_environment(&host, &overrides);
        assert_eq!(out.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(out.get("CUSTOM_VAR").map(String::as_str), Some("ok"));
        assert_eq!(out.get("USER_VAR").map(String::as_str), Some("kept"));
        assert!(!out.contains_key("SECRET_API_KEY"));
        assert!(!out.contains_key("QWENPAW_RUNTIME_INTERNAL_TOKEN"));
        assert!(!out.contains_key("QWENPAW_RUNTIME_ID"));
        assert!(!out.contains_key("APP_SHUTDOWN_TOKEN"));
    }

    #[test]
    fn builds_bwrap_args_and_detects_violations() {
        let mut policy = SandboxPolicy::new("/tmp");
        policy.mode = SandboxMode::Bubblewrap;
        policy.allow_read_all = true;
        let args = build_bwrap_args(
            &policy,
            "/bin/echo",
            &["hi".into()],
            Some(Path::new("/tmp")),
        );
        assert!(args.contains(&"--ro-bind".to_string()));
        assert!(args.contains(&"--unshare-user".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.ends_with(&["--".to_string(), "/bin/echo".to_string(), "hi".to_string()]));

        assert!(detect_sandbox_violation(0, "Permission denied").is_none());
        assert!(
            detect_sandbox_violation(1, "bwrap: No permissions to creating new namespace")
                .is_some()
        );
        assert!(detect_sandbox_violation(1, "cat: /root/x: Permission denied").is_some());
    }

    #[test]
    fn append_windows_ext_preserves_existing_stem_dots() {
        assert_eq!(
            append_windows_ext(Path::new("python3.12"), "exe"),
            PathBuf::from("python3.12.exe")
        );
        assert_eq!(
            append_windows_ext(&PathBuf::from("tools").join("my.tool.v2"), "cmd"),
            PathBuf::from("tools").join("my.tool.v2.cmd")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_allowlist_preserves_essential_system_vars() {
        assert!(is_volume_root(Path::new("C:\\")));
        assert!(!is_volume_root(Path::new("C:\\Windows")));

        let mut policy = SandboxPolicy::new("C:\\ws");
        policy.env_mode = "allowlist".into();
        let checker = SandboxChecker::new(policy);

        let mut host = BTreeMap::new();
        for (k, v) in [
            ("Path", "C:\\Windows\\System32"),
            ("SystemRoot", "C:\\Windows"),
            ("COMSPEC", "C:\\Windows\\System32\\cmd.exe"),
            ("USERPROFILE", "C:\\Users\\alice"),
            ("TEMP", "C:\\Users\\alice\\AppData\\Local\\Temp"),
            ("TMP", "C:\\Users\\alice\\AppData\\Local\\Temp"),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
            ("WINDIR", "C:\\Windows"),
            ("APPDATA", "C:\\Users\\alice\\AppData\\Roaming"),
            ("LOCALAPPDATA", "C:\\Users\\alice\\AppData\\Local"),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", "\\Users\\alice"),
            ("SECRET_TOKEN", "strip-me"),
        ] {
            host.insert(k.to_string(), v.to_string());
        }

        let out = checker.build_environment(&host, &BTreeMap::new());
        for expected in [
            "Path",
            "SystemRoot",
            "COMSPEC",
            "USERPROFILE",
            "TEMP",
            "TMP",
            "PATHEXT",
            "WINDIR",
            "APPDATA",
            "LOCALAPPDATA",
            "HOMEDRIVE",
            "HOMEPATH",
        ] {
            assert!(out.contains_key(expected), "missing {expected}");
        }
        assert!(!out.contains_key("SECRET_TOKEN"));
    }

    #[test]
    fn expand_tilde_aligns_windows_and_unix_home_precedence() {
        use std::ffi::OsString;

        let make_lookup = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| OsString::from(v))
            }
        };

        // Windows: USERPROFILE > HOMEDRIVE+HOMEPATH > HOME (even when MSYS HOME is set).
        let win_all = make_lookup(&[
            ("HOME", "/c/Users/msys"),
            ("USERPROFILE", r"C:\Users\alice"),
            ("HOMEDRIVE", "D:"),
            ("HOMEPATH", r"\Users\drive_user"),
        ]);
        assert_eq!(
            expand_tilde_with(Path::new("~/.qwenpaw"), win_all, true),
            PathBuf::from(r"C:\Users\alice").join(".qwenpaw")
        );
        assert_eq!(
            expand_tilde_with(Path::new("~"), win_all, true),
            PathBuf::from(r"C:\Users\alice")
        );

        // Windows: blank USERPROFILE falls back to HOMEDRIVE + HOMEPATH.
        let win_drive = make_lookup(&[
            ("HOME", "/c/Users/msys"),
            ("USERPROFILE", "   "),
            ("HOMEDRIVE", "C:"),
            ("HOMEPATH", r"\Users\bob"),
        ]);
        assert_eq!(
            expand_tilde_with(Path::new(r"~\secret"), win_drive, true),
            PathBuf::from(r"C:\Users\bob").join("secret")
        );

        // Windows: synthetic HOME fallback when USERPROFILE and HOMEPATH are absent.
        let win_home_only = make_lookup(&[("HOME", r"C:\Users\synth")]);
        assert_eq!(
            expand_tilde_with(Path::new("~/"), win_home_only, true),
            PathBuf::from(r"C:\Users\synth")
        );

        // Unix: only HOME is consulted; USERPROFILE is ignored.
        let unix_env = make_lookup(&[("HOME", "/home/alice"), ("USERPROFILE", r"C:\Users\alice")]);
        assert_eq!(
            expand_tilde_with(Path::new("~/ws"), unix_env, false),
            PathBuf::from("/home/alice").join("ws")
        );
        let unix_missing_home = make_lookup(&[("USERPROFILE", r"C:\Users\alice")]);
        assert_eq!(
            expand_tilde_with(Path::new("~/ws"), unix_missing_home, false),
            PathBuf::from("~/ws")
        );
    }
}
