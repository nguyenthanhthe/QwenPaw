//! Runtime constants, environment variable loaders, and directory resolution.
//!
//! Mirrors `src/qwenpaw/constant.py`.

#![forbid(unsafe_code)]

use std::env;
use std::path::{Component, Path, PathBuf};

// ---------------------------------------------------------------------------
// Environment variable names
// ---------------------------------------------------------------------------

pub const WORKING_DIR_ENV: &str = "QWENPAW_WORKING_DIR";
pub const SECRET_DIR_ENV: &str = "QWENPAW_SECRET_DIR";
pub const BACKUP_DIR_ENV: &str = "QWENPAW_BACKUP_DIR";
pub const KEYRING_ACCOUNT_ENV: &str = "QWENPAW_KEYRING_ACCOUNT";
pub const CUSTOM_AGENT_STARTUP_CONCURRENCY_ENV: &str = "QWENPAW_CUSTOM_AGENT_STARTUP_CONCURRENCY";
pub const CONFIG_FILE_ENV: &str = "QWENPAW_CONFIG_FILE";
pub const JOBS_FILE_ENV: &str = "QWENPAW_JOBS_FILE";
pub const CHATS_FILE_ENV: &str = "QWENPAW_CHATS_FILE";
pub const TOKEN_USAGE_FILE_ENV: &str = "QWENPAW_TOKEN_USAGE_FILE";
pub const HEARTBEAT_FILE_ENV: &str = "QWENPAW_HEARTBEAT_FILE";
pub const DEBUG_HISTORY_FILE_ENV: &str = "QWENPAW_DEBUG_HISTORY_FILE";
pub const LOG_LEVEL_ENV: &str = "QWENPAW_LOG_LEVEL";
pub const DESKTOP_PORT_ENV: &str = "QWENPAW_DESKTOP_PORT";
pub const RUNNING_IN_CONTAINER_ENV: &str = "QWENPAW_RUNNING_IN_CONTAINER";
pub const MODEL_PROVIDER_CHECK_TIMEOUT_ENV: &str = "QWENPAW_MODEL_PROVIDER_CHECK_TIMEOUT";
pub const PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH_ENV: &str = "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH";
pub const DOCS_ENABLED_ENV: &str = "QWENPAW_OPENAPI_DOCS";
pub const MEMORY_COMPACT_KEEP_RECENT_ENV: &str = "QWENPAW_MEMORY_COMPACT_KEEP_RECENT";
pub const MEMORY_COMPACT_RATIO_ENV: &str = "QWENPAW_MEMORY_COMPACT_RATIO";
pub const CORS_ORIGINS_ENV: &str = "QWENPAW_CORS_ORIGINS";
pub const UPLOAD_MAX_SIZE_MB_ENV: &str = "QWENPAW_UPLOAD_MAX_SIZE_MB";
pub const LLM_MAX_RETRIES_ENV: &str = "QWENPAW_LLM_MAX_RETRIES";
pub const LLM_BACKOFF_BASE_ENV: &str = "QWENPAW_LLM_BACKOFF_BASE";
pub const LLM_BACKOFF_CAP_ENV: &str = "QWENPAW_LLM_BACKOFF_CAP";
pub const LLM_MAX_CONCURRENT_ENV: &str = "QWENPAW_LLM_MAX_CONCURRENT";
pub const LLM_MAX_QPM_ENV: &str = "QWENPAW_LLM_MAX_QPM";
pub const LLM_RATE_LIMIT_PAUSE_ENV: &str = "QWENPAW_LLM_RATE_LIMIT_PAUSE";
pub const LLM_RATE_LIMIT_JITTER_ENV: &str = "QWENPAW_LLM_RATE_LIMIT_JITTER";
pub const LLM_ACQUIRE_TIMEOUT_ENV: &str = "QWENPAW_LLM_ACQUIRE_TIMEOUT";
pub const LLM_STREAM_FIRST_CONTENT_TIMEOUT_ENV: &str = "QWENPAW_LLM_STREAM_FIRST_CONTENT_TIMEOUT";
pub const LLM_STREAM_IDLE_TIMEOUT_ENV: &str = "QWENPAW_LLM_STREAM_IDLE_TIMEOUT";
pub const TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS_ENV: &str =
    "QWENPAW_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS";
pub const TOOL_GUARD_APPROVAL_HEARTBEAT_INTERVAL_ENV: &str =
    "QWENPAW_TOOL_GUARD_APPROVAL_HEARTBEAT_INTERVAL";
pub const TOOL_RESULT_SNAPSHOT_MIN_BYTES_ENV: &str = "QWENPAW_TOOL_RESULT_SNAPSHOT_MIN_BYTES";
pub const TOOL_RESULT_SNAPSHOT_GROWTH_ENV: &str = "QWENPAW_TOOL_RESULT_SNAPSHOT_GROWTH";
pub const CAPABILITY_CACHE_TTL_SECONDS_ENV: &str = "QWENPAW_CAPABILITY_CACHE_TTL_SECONDS";

// ---------------------------------------------------------------------------
// Static constants
// ---------------------------------------------------------------------------

pub const PROJECT_NAME: &str = "QwenPaw";

// Message metadata tags shared across agent middleware and memory managers.
pub const QWENPAW_MESSAGE_TAG_KEY: &str = "qwenpaw_tag";
pub const QWENPAW_CLIENT_MESSAGE_ID_KEY: &str = "qwenpaw_client_message_id";
pub const QWENPAW_USER_CONTENT_KEY: &str = "qwenpaw_original_user_content";
pub const SCROLL_MEMORY_MESSAGE_TAG: &str = "scroll_memory";
pub const AUTO_MEMORY_SEARCH_BLOCK_IDS_KEY: &str = "auto_memory_search_block_ids";
pub const EXTERNAL_USER_QUERY_MESSAGE_TAG: &str = "external_user_query";
pub const AUTO_CONTINUE_MESSAGE_TAG: &str = "auto_continue";
pub const LOOP_CONTINUATION_MESSAGE_TAG: &str = "loop_continuation";
pub const RUBRIC_EVALUATION_MESSAGE_TAG: &str = "rubric_evaluation";
pub const SYNTHETIC_USER_MESSAGE_TAGS: &[&str] = &[
    AUTO_CONTINUE_MESSAGE_TAG,
    LOOP_CONTINUATION_MESSAGE_TAG,
    RUBRIC_EVALUATION_MESSAGE_TAG,
];

pub const CODING_PROJECT_SUBDIR: &str = "coding_projects";
pub const SUPPORTED_AGENT_LANGUAGES: &[&str] = &["en", "zh", "ru"];

pub const BUILTIN_QA_AGENT_ID: &str = "QwenPaw_QA_Agent_0.2";
pub const BUILTIN_QA_AGENT_NAME: &str = "QA Agent";
pub const BUILTIN_QA_AGENT_SKILL_NAMES: &[&str] = &["guidance", "QA_source_index"];
pub const LEGACY_QA_AGENT_ID: &str = "CoPaw_QA_Agent_0.1beta1";

pub const DEFAULT_CONFIG_FILE: &str = "config.json";
pub const DEFAULT_JOBS_FILE: &str = "jobs.json";
pub const DEFAULT_CHATS_FILE: &str = "chats.json";
pub const DEFAULT_TOKEN_USAGE_FILE: &str = "token_usage.json";
pub const DEFAULT_HEARTBEAT_FILE: &str = "HEARTBEAT.md";
pub const DEFAULT_DEBUG_HISTORY_FILE: &str = "debug_history.jsonl";

pub const HEARTBEAT_DEFAULT_EVERY: &str = "6h";
pub const HEARTBEAT_DEFAULT_TARGET: &str = "main";
pub const HEARTBEAT_DEFAULT_TIMEOUT_SECONDS: u64 = 300;
pub const HEARTBEAT_MAX_TIMEOUT_SECONDS: u64 = 3600;
pub const HEARTBEAT_TARGET_LAST: &str = "last";
pub const HEARTBEAT_TARGET_INBOX: &str = "inbox";

pub const DEFAULT_STREAM_TASK_TIMEOUT_SECONDS: u64 = 3600;
pub const DEFAULT_SPAWN_FOREGROUND_TIMEOUT_SECONDS: u64 = 600;
pub const MAX_LOAD_HISTORY_COUNT: usize = 10_000;

pub const DEFAULT_CUSTOM_AGENT_STARTUP_CONCURRENCY: i64 = 5;
pub const DEFAULT_MODEL_PROVIDER_CHECK_TIMEOUT: f64 = 5.0;
pub const DEFAULT_MEMORY_COMPACT_KEEP_RECENT: i64 = 3;
pub const DEFAULT_MEMORY_COMPACT_RATIO: f64 = 0.7;

pub const DEFAULT_LLM_MAX_RETRIES: i64 = 3;
pub const DEFAULT_LLM_BACKOFF_BASE: f64 = 1.0;
pub const DEFAULT_LLM_BACKOFF_CAP: f64 = 10.0;
pub const DEFAULT_LLM_MAX_CONCURRENT: i64 = 10;
pub const DEFAULT_LLM_MAX_QPM: i64 = 600;
pub const DEFAULT_LLM_RATE_LIMIT_PAUSE: f64 = 5.0;
pub const DEFAULT_LLM_RATE_LIMIT_JITTER: f64 = 1.0;
pub const DEFAULT_LLM_ACQUIRE_TIMEOUT: f64 = 300.0;
pub const DEFAULT_LLM_STREAM_FIRST_CONTENT_TIMEOUT: f64 = 30.0;
pub const DEFAULT_LLM_STREAM_IDLE_TIMEOUT: f64 = 30.0;

pub const DEFAULT_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS: f64 = 300.0;
pub const DEFAULT_TOOL_GUARD_APPROVAL_HEARTBEAT_INTERVAL: f64 = 15.0;
pub const DEFAULT_TOOL_RESULT_SNAPSHOT_MIN_BYTES: i64 = 1024;
pub const DEFAULT_TOOL_RESULT_SNAPSHOT_GROWTH: i64 = 2;
pub const DEFAULT_CAPABILITY_CACHE_TTL_SECONDS: f64 = 1800.0;

pub const TRUNCATION_NOTICE_MARKER: &str = "<<<TRUNCATED>>>";
pub const MEDIA_UNSUPPORTED_PLACEHOLDER: &str =
    "[Media content removed - model does not support this media type]";

// ---------------------------------------------------------------------------
// EnvVarLoader
// ---------------------------------------------------------------------------

/// Load and parse environment variables with type-safe defaults and bounds.
///
/// Matches `EnvVarLoader` in `src/qwenpaw/constant.py`.
pub struct EnvVarLoader;

impl EnvVarLoader {
    /// Get a boolean environment variable (`"true"`, `"1"`, `"yes"`, case-insensitive).
    pub fn get_bool(env_var: &str, default: bool) -> bool {
        Self::get_bool_with(env_var, default, |k| env::var(k).ok())
    }

    /// Pure variant of [`Self::get_bool`] accepting an explicit lookup function.
    pub fn get_bool_with<F>(env_var: &str, default: bool, lookup: F) -> bool
    where
        F: Fn(&str) -> Option<String>,
    {
        match lookup(env_var) {
            Some(val) => matches!(val.to_lowercase().as_str(), "true" | "1" | "yes"),
            None => default,
        }
    }

    /// Get a float environment variable with optional bounds and infinity handling.
    pub fn get_float(
        env_var: &str,
        default: f64,
        min_value: Option<f64>,
        max_value: Option<f64>,
        allow_inf: bool,
    ) -> f64 {
        Self::get_float_with(env_var, default, min_value, max_value, allow_inf, |k| {
            env::var(k).ok()
        })
    }

    /// Pure variant of [`Self::get_float`] accepting an explicit lookup function.
    pub fn get_float_with<F>(
        env_var: &str,
        default: f64,
        min_value: Option<f64>,
        max_value: Option<f64>,
        allow_inf: bool,
        lookup: F,
    ) -> f64
    where
        F: Fn(&str) -> Option<String>,
    {
        let value = match lookup(env_var) {
            Some(raw) => match raw.trim().parse::<f64>() {
                Ok(parsed) => parsed,
                Err(_) => return default,
            },
            None => default,
        };
        if let Some(min_v) = min_value {
            if value < min_v {
                return min_v;
            }
        }
        if let Some(max_v) = max_value {
            if value > max_v {
                return max_v;
            }
        }
        if !allow_inf && value.is_infinite() {
            return default;
        }
        value
    }

    /// Get an integer environment variable with optional inclusive bounds.
    pub fn get_int(
        env_var: &str,
        default: i64,
        min_value: Option<i64>,
        max_value: Option<i64>,
    ) -> i64 {
        Self::get_int_with(env_var, default, min_value, max_value, |k| env::var(k).ok())
    }

    /// Pure variant of [`Self::get_int`] accepting an explicit lookup function.
    pub fn get_int_with<F>(
        env_var: &str,
        default: i64,
        min_value: Option<i64>,
        max_value: Option<i64>,
        lookup: F,
    ) -> i64
    where
        F: Fn(&str) -> Option<String>,
    {
        let value = match lookup(env_var) {
            Some(raw) => match raw.trim().parse::<i64>() {
                Ok(parsed) => parsed,
                Err(_) => return default,
            },
            None => default,
        };
        if let Some(min_v) = min_value {
            if value < min_v {
                return min_v;
            }
        }
        if let Some(max_v) = max_value {
            if value > max_v {
                return max_v;
            }
        }
        value
    }

    /// Get a string environment variable with a default fallback.
    pub fn get_str(env_var: &str, default: &str) -> String {
        Self::get_str_with(env_var, default, |k| env::var(k).ok())
    }

    /// Pure variant of [`Self::get_str`] accepting an explicit lookup function.
    pub fn get_str_with<F>(env_var: &str, default: &str, lookup: F) -> String
    where
        F: Fn(&str) -> Option<String>,
    {
        lookup(env_var).unwrap_or_else(|| default.to_string())
    }
}

// ---------------------------------------------------------------------------
// Path normalization & directory resolution
// ---------------------------------------------------------------------------

/// Strip Windows verbatim prefixes (`\\?\UNC\`, `\\?\X:\`) when `windows` is `true`.
pub fn normalize_resolved_path_with(path: PathBuf, windows: bool) -> PathBuf {
    if windows {
        let raw = path.to_string_lossy();
        if raw
            .as_bytes()
            .get(..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(br"\\?\unc\"))
        {
            return PathBuf::from(format!(r"\\{}", &raw[8..]));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            let bytes = rest.as_bytes();
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
            {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

/// Strip Windows verbatim prefixes (`\\?\UNC\`, `\\?\X:\`) on Windows.
pub fn normalize_resolved_path(path: PathBuf) -> PathBuf {
    normalize_resolved_path_with(path, cfg!(windows))
}

/// Resolve the current user's home directory using an explicit env lookup.
///
/// When `windows` is `true`, follows Python `ntpath.expanduser` priority with
/// a `HOME` fallback for synthetic harnesses:
/// 1. `USERPROFILE` (non-empty)
/// 2. `HOMEDRIVE` + `HOMEPATH` (when `HOMEPATH` is non-empty)
/// 3. `HOME` (non-empty)
///
/// On Unix (`windows = false`), checks `HOME` (non-empty).
pub fn resolve_home_dir_with<F>(lookup: F, windows: bool) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let non_empty = |key: &str| -> Option<std::ffi::OsString> {
        lookup(key).and_then(|val| {
            let text = val.to_string_lossy();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() == text.len() {
                Some(val)
            } else {
                Some(std::ffi::OsString::from(trimmed))
            }
        })
    };

    if windows {
        if let Some(profile) = non_empty("USERPROFILE") {
            return Some(PathBuf::from(profile));
        }
        if let Some(home_path) = non_empty("HOMEPATH") {
            let combined = match non_empty("HOMEDRIVE") {
                Some(drive) => {
                    let drive_s = drive.to_string_lossy();
                    let path_s = home_path.to_string_lossy();
                    if drive_s.ends_with(['\\', '/']) && path_s.starts_with(['\\', '/']) {
                        std::ffi::OsString::from(format!(
                            "{}{}",
                            drive_s.trim_end_matches(['\\', '/']),
                            path_s
                        ))
                    } else {
                        let mut buf = drive;
                        buf.push(&home_path);
                        buf
                    }
                }
                None => home_path,
            };
            return Some(PathBuf::from(combined));
        }
    }

    non_empty("HOME").map(PathBuf::from)
}

/// Resolve the current user's home directory from the process environment.
pub fn current_home_dir() -> Option<PathBuf> {
    resolve_home_dir_with(|k| env::var_os(k), cfg!(windows))
}

/// Expand leading `~` or `~/...` against `home`.
pub fn expand_tilde(raw: &str, home: Option<&Path>) -> PathBuf {
    if raw == "~" {
        if let Some(h) = home {
            return h.to_path_buf();
        }
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix(r"~\")) {
        if let Some(h) = home {
            return h.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Lexically normalize `.` and `..` components without requiring the path to exist.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Match Python's `Path(raw).expanduser().resolve()` even for non-existent paths.
fn resolve_path(raw: &str, home: Option<&Path>, cwd: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(raw, home);
    let abs = if expanded.is_absolute() {
        expanded
    } else if let Some(base) = cwd {
        base.join(expanded)
    } else if let Ok(current) = env::current_dir() {
        current.join(expanded)
    } else {
        expanded
    };

    let normalized = normalize_lexical(&abs);

    // Canonicalize the deepest existing ancestor so symlinks resolve like Python's Path.resolve().
    let mut existing: &Path = normalized.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                match existing.parent() {
                    Some(parent) => existing = parent,
                    None => break,
                }
            }
            None => break,
        }
    }
    let resolved = match std::fs::canonicalize(existing) {
        Ok(mut canon) => {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            canon
        }
        Err(_) => normalized,
    };

    normalize_resolved_path(resolved)
}

/// Resolve `WORKING_DIR` using explicit inputs (deterministic for testing).
///
/// Priority:
/// 1. `QWENPAW_WORKING_DIR` if non-empty
/// 2. `~/.copaw` if `legacy_copaw_exists` is true
/// 3. `~/.qwenpaw`
pub fn resolve_working_dir_with<F>(
    lookup: F,
    home: Option<&Path>,
    legacy_copaw_exists: bool,
    cwd: Option<&Path>,
) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let explicit = EnvVarLoader::get_str_with(WORKING_DIR_ENV, "", lookup);
    if !explicit.is_empty() {
        return resolve_path(&explicit, home, cwd);
    }
    if legacy_copaw_exists {
        resolve_path("~/.copaw", home, cwd)
    } else {
        resolve_path("~/.qwenpaw", home, cwd)
    }
}

/// Resolve `WORKING_DIR` from the process environment and filesystem.
pub fn resolve_working_dir() -> PathBuf {
    let home = current_home_dir();
    let legacy_exists = home.as_deref().is_some_and(|h| h.join(".copaw").exists());
    resolve_working_dir_with(|k| env::var(k).ok(), home.as_deref(), legacy_exists, None)
}

/// Resolve `SECRET_DIR` using explicit inputs (`QWENPAW_SECRET_DIR` else `<WORKING_DIR>.secret`).
pub fn resolve_secret_dir_with<F>(
    working_dir: &Path,
    lookup: F,
    home: Option<&Path>,
    cwd: Option<&Path>,
) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let default = format!("{}.secret", working_dir.display());
    let raw = EnvVarLoader::get_str_with(SECRET_DIR_ENV, &default, lookup);
    resolve_path(&raw, home, cwd)
}

/// Resolve `SECRET_DIR` from the process environment.
pub fn resolve_secret_dir(working_dir: &Path) -> PathBuf {
    let home = current_home_dir();
    resolve_secret_dir_with(working_dir, |k| env::var(k).ok(), home.as_deref(), None)
}

/// Resolve `BACKUP_DIR` using explicit inputs (`QWENPAW_BACKUP_DIR` else `<WORKING_DIR>.backups`).
pub fn resolve_backup_dir_with<F>(
    working_dir: &Path,
    lookup: F,
    home: Option<&Path>,
    cwd: Option<&Path>,
) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let default = format!("{}.backups", working_dir.display());
    let raw = EnvVarLoader::get_str_with(BACKUP_DIR_ENV, &default, lookup);
    resolve_path(&raw, home, cwd)
}

/// Resolve `BACKUP_DIR` from the process environment.
pub fn resolve_backup_dir(working_dir: &Path) -> PathBuf {
    let home = current_home_dir();
    resolve_backup_dir_with(working_dir, |k| env::var(k).ok(), home.as_deref(), None)
}

/// Resolved QwenPaw filesystem layout rooted at `working_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    pub working_dir: PathBuf,
    pub secret_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub memory_dir: PathBuf,
    pub plugins_dir: PathBuf,
    pub models_dir: PathBuf,
    pub media_dir: PathBuf,
    pub local_models_dir: PathBuf,
    pub config_file: PathBuf,
    pub jobs_file: PathBuf,
    pub chats_file: PathBuf,
    pub token_usage_file: PathBuf,
    pub heartbeat_file: PathBuf,
    pub debug_history_file: PathBuf,
    pub env_file: PathBuf,
}

impl RuntimePaths {
    /// Resolve all paths from the current process environment.
    pub fn resolve() -> Self {
        let home = current_home_dir();
        let legacy_exists = home.as_deref().is_some_and(|h| h.join(".copaw").exists());
        Self::resolve_with(|k| env::var(k).ok(), home.as_deref(), legacy_exists, None)
    }

    /// Resolve all paths using an explicit environment lookup and home directory.
    pub fn resolve_with<F>(
        lookup: F,
        home: Option<&Path>,
        legacy_copaw_exists: bool,
        cwd: Option<&Path>,
    ) -> Self
    where
        F: Fn(&str) -> Option<String> + Copy,
    {
        let working_dir = resolve_working_dir_with(lookup, home, legacy_copaw_exists, cwd);
        let secret_dir = resolve_secret_dir_with(&working_dir, lookup, home, cwd);
        let backup_dir = resolve_backup_dir_with(&working_dir, lookup, home, cwd);
        let config_name = EnvVarLoader::get_str_with(CONFIG_FILE_ENV, DEFAULT_CONFIG_FILE, lookup);
        let jobs_name = EnvVarLoader::get_str_with(JOBS_FILE_ENV, DEFAULT_JOBS_FILE, lookup);
        let chats_name = EnvVarLoader::get_str_with(CHATS_FILE_ENV, DEFAULT_CHATS_FILE, lookup);
        let token_usage_name =
            EnvVarLoader::get_str_with(TOKEN_USAGE_FILE_ENV, DEFAULT_TOKEN_USAGE_FILE, lookup);
        let heartbeat_name =
            EnvVarLoader::get_str_with(HEARTBEAT_FILE_ENV, DEFAULT_HEARTBEAT_FILE, lookup);
        let debug_history_name =
            EnvVarLoader::get_str_with(DEBUG_HISTORY_FILE_ENV, DEFAULT_DEBUG_HISTORY_FILE, lookup);

        Self {
            memory_dir: working_dir.join("memory"),
            plugins_dir: working_dir.join("plugins"),
            models_dir: working_dir.join("models"),
            media_dir: working_dir.join("media"),
            local_models_dir: working_dir.join("local_models"),
            config_file: working_dir.join(config_name),
            jobs_file: working_dir.join(jobs_name),
            chats_file: working_dir.join(chats_name),
            token_usage_file: working_dir.join(token_usage_name),
            heartbeat_file: working_dir.join(heartbeat_name),
            debug_history_file: working_dir.join(debug_history_name),
            env_file: working_dir.join(".env"),
            working_dir,
            secret_dir,
            backup_dir,
        }
    }

    /// Construct default paths rooted at a given `working_dir` without reading env vars.
    pub fn from_working_dir(working_dir: impl Into<PathBuf>) -> Self {
        let working_dir = working_dir.into();
        let secret_dir = PathBuf::from(format!("{}.secret", working_dir.display()));
        let backup_dir = PathBuf::from(format!("{}.backups", working_dir.display()));
        Self {
            memory_dir: working_dir.join("memory"),
            plugins_dir: working_dir.join("plugins"),
            models_dir: working_dir.join("models"),
            media_dir: working_dir.join("media"),
            local_models_dir: working_dir.join("local_models"),
            config_file: working_dir.join(DEFAULT_CONFIG_FILE),
            jobs_file: working_dir.join(DEFAULT_JOBS_FILE),
            chats_file: working_dir.join(DEFAULT_CHATS_FILE),
            token_usage_file: working_dir.join(DEFAULT_TOKEN_USAGE_FILE),
            heartbeat_file: working_dir.join(DEFAULT_HEARTBEAT_FILE),
            debug_history_file: working_dir.join(DEFAULT_DEBUG_HISTORY_FILE),
            env_file: working_dir.join(".env"),
            working_dir,
            secret_dir,
            backup_dir,
        }
    }
}

// ---------------------------------------------------------------------------
// Dynamic env-backed getters mirroring constant.py module-level values
// ---------------------------------------------------------------------------

pub fn working_dir() -> PathBuf {
    resolve_working_dir()
}

pub fn secret_dir() -> PathBuf {
    let wd = resolve_working_dir();
    resolve_secret_dir(&wd)
}

pub fn backup_dir() -> PathBuf {
    let wd = resolve_working_dir();
    resolve_backup_dir(&wd)
}

pub fn config_file() -> String {
    EnvVarLoader::get_str(CONFIG_FILE_ENV, DEFAULT_CONFIG_FILE)
}

pub fn jobs_file() -> String {
    EnvVarLoader::get_str(JOBS_FILE_ENV, DEFAULT_JOBS_FILE)
}

pub fn chats_file() -> String {
    EnvVarLoader::get_str(CHATS_FILE_ENV, DEFAULT_CHATS_FILE)
}

pub fn token_usage_file() -> String {
    EnvVarLoader::get_str(TOKEN_USAGE_FILE_ENV, DEFAULT_TOKEN_USAGE_FILE)
}

pub fn heartbeat_file() -> String {
    EnvVarLoader::get_str(HEARTBEAT_FILE_ENV, DEFAULT_HEARTBEAT_FILE)
}

pub fn debug_history_file() -> String {
    EnvVarLoader::get_str(DEBUG_HISTORY_FILE_ENV, DEFAULT_DEBUG_HISTORY_FILE)
}

pub fn custom_agent_startup_concurrency() -> usize {
    EnvVarLoader::get_int(
        CUSTOM_AGENT_STARTUP_CONCURRENCY_ENV,
        DEFAULT_CUSTOM_AGENT_STARTUP_CONCURRENCY,
        Some(1),
        None,
    ) as usize
}

pub fn desktop_port() -> String {
    EnvVarLoader::get_str(DESKTOP_PORT_ENV, "")
}

pub fn running_in_container() -> bool {
    EnvVarLoader::get_bool(RUNNING_IN_CONTAINER_ENV, false)
}

pub fn model_provider_check_timeout() -> f64 {
    EnvVarLoader::get_float(
        MODEL_PROVIDER_CHECK_TIMEOUT_ENV,
        DEFAULT_MODEL_PROVIDER_CHECK_TIMEOUT,
        Some(0.0),
        None,
        false,
    )
}

pub fn docs_enabled() -> bool {
    EnvVarLoader::get_bool(DOCS_ENABLED_ENV, false)
}

pub fn memory_compact_keep_recent() -> usize {
    EnvVarLoader::get_int(
        MEMORY_COMPACT_KEEP_RECENT_ENV,
        DEFAULT_MEMORY_COMPACT_KEEP_RECENT,
        Some(0),
        None,
    ) as usize
}

pub fn memory_compact_ratio() -> f64 {
    EnvVarLoader::get_float(
        MEMORY_COMPACT_RATIO_ENV,
        DEFAULT_MEMORY_COMPACT_RATIO,
        Some(0.0),
        None,
        false,
    )
}

pub fn cors_origins() -> String {
    EnvVarLoader::get_str(CORS_ORIGINS_ENV, "")
        .trim()
        .to_string()
}

pub fn upload_max_size_mb() -> Option<u64> {
    upload_max_size_mb_with(|k| env::var(k).ok())
}

pub fn upload_max_size_mb_with<F>(lookup: F) -> Option<u64>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = EnvVarLoader::get_str_with(UPLOAD_MAX_SIZE_MB_ENV, "", lookup);
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed.parse::<u64>().ok()
    } else {
        None
    }
}

pub fn llm_max_retries() -> u32 {
    EnvVarLoader::get_int(LLM_MAX_RETRIES_ENV, DEFAULT_LLM_MAX_RETRIES, Some(0), None) as u32
}

pub fn llm_backoff_base() -> f64 {
    EnvVarLoader::get_float(
        LLM_BACKOFF_BASE_ENV,
        DEFAULT_LLM_BACKOFF_BASE,
        Some(0.1),
        None,
        false,
    )
}

pub fn llm_backoff_cap() -> f64 {
    EnvVarLoader::get_float(
        LLM_BACKOFF_CAP_ENV,
        DEFAULT_LLM_BACKOFF_CAP,
        Some(0.5),
        None,
        false,
    )
}

pub fn llm_max_concurrent() -> usize {
    EnvVarLoader::get_int(
        LLM_MAX_CONCURRENT_ENV,
        DEFAULT_LLM_MAX_CONCURRENT,
        Some(1),
        None,
    ) as usize
}

pub fn llm_max_qpm() -> u32 {
    EnvVarLoader::get_int(LLM_MAX_QPM_ENV, DEFAULT_LLM_MAX_QPM, Some(0), None) as u32
}

pub fn llm_rate_limit_pause() -> f64 {
    EnvVarLoader::get_float(
        LLM_RATE_LIMIT_PAUSE_ENV,
        DEFAULT_LLM_RATE_LIMIT_PAUSE,
        Some(1.0),
        None,
        false,
    )
}

pub fn llm_rate_limit_jitter() -> f64 {
    EnvVarLoader::get_float(
        LLM_RATE_LIMIT_JITTER_ENV,
        DEFAULT_LLM_RATE_LIMIT_JITTER,
        Some(0.0),
        None,
        false,
    )
}

pub fn llm_acquire_timeout() -> f64 {
    EnvVarLoader::get_float(
        LLM_ACQUIRE_TIMEOUT_ENV,
        DEFAULT_LLM_ACQUIRE_TIMEOUT,
        Some(10.0),
        None,
        false,
    )
}

pub fn llm_stream_first_content_timeout() -> f64 {
    EnvVarLoader::get_float(
        LLM_STREAM_FIRST_CONTENT_TIMEOUT_ENV,
        DEFAULT_LLM_STREAM_FIRST_CONTENT_TIMEOUT,
        Some(0.0),
        None,
        false,
    )
}

pub fn llm_stream_idle_timeout() -> f64 {
    EnvVarLoader::get_float(
        LLM_STREAM_IDLE_TIMEOUT_ENV,
        DEFAULT_LLM_STREAM_IDLE_TIMEOUT,
        Some(0.0),
        None,
        false,
    )
}

pub fn tool_guard_approval_timeout_seconds() -> f64 {
    EnvVarLoader::get_float(
        TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS_ENV,
        DEFAULT_TOOL_GUARD_APPROVAL_TIMEOUT_SECONDS,
        Some(1.0),
        None,
        true,
    )
}

pub fn tool_guard_approval_heartbeat_interval() -> f64 {
    EnvVarLoader::get_float(
        TOOL_GUARD_APPROVAL_HEARTBEAT_INTERVAL_ENV,
        DEFAULT_TOOL_GUARD_APPROVAL_HEARTBEAT_INTERVAL,
        Some(5.0),
        None,
        true,
    )
}

pub fn tool_result_snapshot_min_bytes() -> usize {
    EnvVarLoader::get_int(
        TOOL_RESULT_SNAPSHOT_MIN_BYTES_ENV,
        DEFAULT_TOOL_RESULT_SNAPSHOT_MIN_BYTES,
        Some(1),
        None,
    ) as usize
}

pub fn tool_result_snapshot_growth() -> usize {
    EnvVarLoader::get_int(
        TOOL_RESULT_SNAPSHOT_GROWTH_ENV,
        DEFAULT_TOOL_RESULT_SNAPSHOT_GROWTH,
        Some(1),
        None,
    ) as usize
}

pub fn capability_cache_ttl_seconds() -> f64 {
    EnvVarLoader::get_float(
        CAPABILITY_CACHE_TTL_SECONDS_ENV,
        DEFAULT_CAPABILITY_CACHE_TTL_SECONDS,
        Some(0.0),
        None,
        true,
    )
}
