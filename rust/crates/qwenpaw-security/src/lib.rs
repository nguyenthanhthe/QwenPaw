//! Pure-Rust security, secret storage, authentication, tool-call guarding,
//! skill scanning, and governance crate for QwenPaw.
//!
//! Wire formats match upstream Python implementations byte-for-byte:
//! - [`secret_store`]: `"ENC:"` + standard Fernet (`0x80` || timestamp || IV || AES-128-CBC || HMAC-SHA256)
//! - [`auth`]: 2-part `<urlsafe_b64(json_payload)>.<hex_hmac_sha256>` tokens + salted SHA-256
//! - [`tool_guard`]: destructive safety checks, embedded YAML rules, file & shell-evasion guardians
//! - [`skill_scanner`]: embedded YAML signature packs, scan policy, pattern analyzer, blocked history
//! - [`governance`]: 3-phase `GovernancePolicy`, `ResourceGovernor`, SQLite `AuditLogger`, approvals

#![forbid(unsafe_code)]

pub mod auth;
pub mod governance;
pub mod secret_store;
mod shell_norm;
pub mod skill_scanner;
pub mod tool_guard;

pub use shell_norm::{current_home_dir_with, expand_user_with};

pub use auth::{
    check_runtime_internal_token, extract_token, hash_password, is_loopback_ip, is_trusted_proxy,
    normalize_ip, resolve_client_ip, runtime_token_matches, verify_password, AuthFileData,
    AuthProxyConfig, AuthService, AuthUser, TokenClaims, AUTH_ENABLED_ENV, AUTH_PASSWORD_ENV,
    AUTH_USERNAME_ENV, PUBLIC_PATHS, PUBLIC_PREFIXES, RUNTIME_TOKEN_ENV, RUNTIME_TOKEN_HEADER,
    TOKEN_EXPIRY_MAX, TOKEN_EXPIRY_SECONDS,
};
pub use governance::{
    approval_display_fields, load_governance_policy, save_governance_policy, ApprovalActor,
    ApprovalDisplayFields, ApprovalIdentityMismatchError, ApprovalIdentityPolicy,
    ApprovalRequestSummary, ApprovalRule, ApprovalService, AuditEvent, AuditLog, AuditLogger,
    AuditQuery, DetectionRuleConfig, GovernanceAction, GovernanceDecision, GovernanceFinding,
    GovernancePolicy, GovernanceRule, MountSpec, PendingApproval, PortRule, ResourceGovernor,
    SandboxCapability, SandboxConfig, SandboxMode, ToolCallSpec, ToolRegistry,
};
pub use secret_store::{
    decrypt, decrypt_json_fields, default_secret_store, encrypt, encrypt_json_fields, is_encrypted,
    mask_secret_value, reload_master_key_from_disk, restore_masked_secret_value, Fernet,
    InMemoryKeyring, KeyringBackend, NoopKeyring, SecretStore, AUTH_SECRET_FIELDS, ENC_PREFIX,
    KEYRING_ACCOUNT, KEYRING_SERVICE, KEYRING_SERVICE_LEGACY, PROVIDER_SECRET_FIELDS,
};
pub use skill_scanner::{
    compute_skill_content_hash, is_skill_whitelisted, scan_skill_directory, BlockedHistoryStore,
    BlockedSkillRecord, Finding, PatternAnalyzer, RuleLoader, ScanMode, ScanPolicy, ScanResult,
    SecurityRule, Severity, SkillAnalyzer, SkillFile, SkillScanner, ThreatCategory, WhitelistEntry,
};
pub use tool_guard::{
    classify_destructive_command, ensure_file_guard_paths, ensure_file_guard_paths_with,
    format_channel_approval_body, format_findings_summary, is_command_catastrophic,
    is_command_destructive, is_path_outside_boundary, load_default_rules,
    load_rules_from_directory, load_rules_from_str, load_rules_from_yaml, ApprovalDecision,
    ApprovalScope, DestructiveKind, FileGuardian, FilePathToolGuardian, GuardFinding, GuardRule,
    GuardSeverity, GuardThreatCategory, RuleBasedToolGuardian, RuleGuardian,
    SharedSafetyToolGuardian, ShellEvasionGuardian, ToolExecutionLevel, ToolGuardEngine,
    ToolGuardResult, ToolGuardian, TOOL_GUARD_DENIED_MARK,
};
