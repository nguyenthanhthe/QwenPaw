//! Governance policy engine, resource governor, SQLite audit log, tool registry,
//! rule generalization, and approval workflow models.
//!
//! Mirrors `src/qwenpaw/governance/` and `src/qwenpaw/app/approvals/`.

#![forbid(unsafe_code)]

pub mod approvals;
pub mod audit;
pub mod generalize;
pub mod policy;
pub mod resource_governor;
pub mod tool_registry;

pub use approvals::{
    approval_display_fields, ApprovalActor, ApprovalDisplayFields, ApprovalIdentityMismatchError,
    ApprovalIdentityPolicy, ApprovalRequestSummary, ApprovalRule, ApprovalService,
    CreateApprovalParams, PendingApproval,
};
pub use audit::{
    AuditEvent, AuditLog, AuditLogger, AuditQuery, AUDIT_MAX_RECORDS, AUDIT_PURGE_COUNT,
};
pub use generalize::{
    exact_match, extract_pattern, is_safe_generalization, NO_GENERALIZE_COMMANDS,
};
pub use policy::{
    check_shell_danger_keywords, default_builtin_rules, default_detection_rules,
    default_shell_evasion_checks, default_user_rules, detect_dangerous_patterns,
    detect_sensitive_paths, fnmatch, glob_escape, glob_match, load_governance_policy, parse_match,
    run_deep_scan, save_governance_policy, DetectionRuleConfig, GovernanceAction,
    GovernanceDecision, GovernanceFinding, GovernancePolicy, GovernanceRule, ToolCallSpec,
    DEFAULT_ENV_BLACKLIST, DEFAULT_SANDBOX_DENY_PATHS, EXTRA_PROJECT_DIR_RULE_REASON,
    FILE_READ_TOOLS, FILE_WRITE_TOOLS,
};
pub use resource_governor::{
    MountSpec, PortRule, ResourceGovernor, SandboxCapability, SandboxConfig, SandboxMode,
};
pub use tool_registry::{
    register_tool_governance, snake_to_pascal, validate_default_policy, validate_tool_type,
    GovernanceRegistrationConflict, ToolRegistry, ALLOWED_DEFAULT_POLICIES, ALLOWED_TOOL_TYPES,
};
