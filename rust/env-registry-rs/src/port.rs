//! The Rust port of `src/qwenpaw/envs/registry.py`.

#![forbid(unsafe_code)]

const INTERNAL_KEYS: &[&str] = &[
    "QWENPAW_DEPENDENCY_STATE_DIR",
    "QWENPAW_RUNTIME_INTERNAL_TOKEN",
    "QWENPAW_RUNTIME_READY_FILE",
    "QWENPAW_INTERNAL_HOST_API_PORT",
];

const PROTECTED_BOOTSTRAP_KEYS: &[&str] = &[
    "QWENPAW_WORKING_DIR",
    "QWENPAW_SECRET_DIR",
    "QWENPAW_DEPENDENCY_STATE_DIR",
    "QWENPAW_RUNTIME_INTERNAL_TOKEN",
    "QWENPAW_RUNTIME_READY_FILE",
    "QWENPAW_INTERNAL_HOST_API_PORT",
];

/// Port of `env_key_identity` (`src/qwenpaw/envs/registry.py:180`).
pub fn env_key_identity(key: String) -> Result<String, String> {
    Ok(key.to_uppercase())
}

/// Port of `is_internal_env_key` (`src/qwenpaw/envs/registry.py:185`).
pub fn is_internal_env_key(key: String) -> Result<bool, String> {
    let identity = key.to_uppercase();
    Ok(INTERNAL_KEYS.contains(&identity.as_str()))
}

/// Port of `is_bootstrap_protected_env_key` (`src/qwenpaw/envs/registry.py:190`).
pub fn is_bootstrap_protected_env_key(key: String) -> Result<bool, String> {
    let identity = key.to_uppercase();
    Ok(PROTECTED_BOOTSTRAP_KEYS.contains(&identity.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_classifies_env_keys() {
        assert_eq!(env_key_identity("foo_Bar".into()), Ok("FOO_BAR".into()));
        assert_eq!(
            is_internal_env_key("qwenpaw_runtime_internal_token".into()),
            Ok(true)
        );
        assert_eq!(is_internal_env_key("QWENPAW_WORKING_DIR".into()), Ok(false));
        assert_eq!(
            is_bootstrap_protected_env_key("qwenpaw_working_dir".into()),
            Ok(true)
        );
        assert_eq!(
            is_bootstrap_protected_env_key("OPENAI_API_KEY".into()),
            Ok(false)
        );
    }
}
