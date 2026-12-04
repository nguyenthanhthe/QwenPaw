//! Pure-Rust sandbox policy checker, `portable-pty` process spawner, and
//! bounded interactive terminal manager for QwenPaw.
//!
//! Mirrors `src/qwenpaw/sandbox/` and `src/qwenpaw/services/terminal.py` while
//! remaining 100% free of `unsafe` code and `EscapeScan`-forbidden process APIs.

#![forbid(unsafe_code)]

pub mod policy;
pub mod spawner;
pub mod terminal;

pub use policy::{
    build_bwrap_args, detect_sandbox_violation, expand_tilde, find_on_path, has_runtime_boundary,
    is_volume_root, normalize_path, probe_sandbox_status, scrub_runtime_env, CommandPolicyHook,
    MountSpec, NoopCommandPolicyHook, PortRule, SandboxChecker, SandboxMode, SandboxPolicy,
    SandboxStatus, NETWORK_DOMAIN_HINT,
};
pub use spawner::{
    ExecutionResult, InteractiveProcess, PortablePtyProcess, PortablePtySpawner, ProcessSpawner,
    SpawnSpec,
};
pub use terminal::{
    default_shell_command, TerminalInfo, TerminalManager, TerminalOutputChunk, TerminalStatus,
    DETACHED_TTL_SECS, MAX_BUFFER, MAX_CHUNK, MAX_INPUT_BYTES, MAX_TERMINALS_GLOBAL,
    MAX_TERMINALS_PER_OWNER,
};
