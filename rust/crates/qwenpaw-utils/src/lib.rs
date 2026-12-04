//! Core pure-Rust utility functions and stores for QwenPaw.
//!
//! Covers JSON recovery/repair, CJK Markdown emphasis normalization, POSIX shell
//! line-continuation normalization, HTTP loopback/probe helpers, media URL path
//! parsing, SQLite URI formatting, HTML-to-Markdown conversion, token & media
//! estimation (+ Qwen2 BPE tokenizer loader), persistent `envs.json` management,
//! and filesystem filename comparison rules.

#![forbid(unsafe_code)]

pub mod envs;
pub mod fs_rules;
pub mod html_md;
pub mod http;
pub mod json;
pub mod markdown_cjk;
pub mod media_paths;
pub mod shell;
pub mod sqlite_uri;
pub mod tokens;

pub use envs::{
    delete_env, env_key_identity, get_env_var_spec, is_bootstrap_protected_env_key,
    is_internal_env_key, is_managed_control_key, is_managed_control_key_in_runtime, load_envs,
    load_envs_into_process, save_env, save_envs, user_environment_key_allowed, validate_env_key,
    validate_env_value, validate_unique_env_keys, EnvMutability, EnvReadonlyReason, EnvStore,
    EnvValueType, EnvVarSpec, PlaintextCipher, ValueCipher, ENV_VAR_SPECS,
};
pub use fs_rules::{platform_name_rules, probe_name_rules, NameRules};
pub use html_md::html_to_markdown;
pub use http::{is_loopback_host, is_loopback_url, probe_host_for_bind_host, trust_env_for_url};
pub use json::{repair_json, safe_json_loads, write_bytes_atomic, write_json_atomic};
pub use markdown_cjk::normalize_cjk_emphasis;
pub use media_paths::{file_url_to_path, local_media_path, media_basename};
pub use shell::{normalize_posix_line_continuations, parse_shell_memory_limit};
pub use sqlite_uri::{sqlite_uri, sqlite_uri_from_str, SqliteOpenMode};
pub use tokens::{
    estimate_data_url_tokens, estimate_inline_media_tokens, estimate_tokens,
    estimate_tokens_with_divisor, fmt_tokens, iter_data_url_spans, DataUrlSpan,
    EstimatedTokenCounter, QwenTokenizer, AUDIO_FALLBACK_TOKENS, AUDIO_MAX_TOKENS,
    AUDIO_TOKENS_PER_SECOND, DEFAULT_ESTIMATE_DIVISOR, EMPTY_MEDIA_TOKENS, FILE_FALLBACK_TOKENS,
    IMAGE_COST_SAFETY_MARGIN, IMAGE_FALLBACK_TOKENS, IMAGE_MAX_TOKENS, IMAGE_PATCH_SIZE,
    VIDEO_FALLBACK_TOKENS,
};
