//! Legacy configuration migrations and transparent secret field encryption/decryption
//! via `qwenpaw_utils::envs::ValueCipher`.

use qwenpaw_types::Result;
use qwenpaw_utils::envs::ValueCipher;
use serde_json::{json, Map, Value};

/// Sensitive JSON field names encrypted at rest inside config & agent profile trees.
const SECRET_FIELD_KEYS: &[&str] = &[
    "api_key",
    "app_secret",
    "access_token",
    "refresh_token",
    "bot_token",
    "app_token",
    "client_secret",
    "encrypt_key",
    "verification_token",
    "password",
    "secret",
    "auth_code",
    "twilio_auth_token",
    "sip_password",
    "dashscope_api_key",
    "livekit_api_secret",
    "sk",
    "app_password",
];

/// Apply backward-compatible migrations to a raw JSON config or agent-profile object in place.
/// Returns `true` if any migration modified the value.
pub fn migrate_raw_config_value(raw: &mut Value) -> bool {
    let Some(root) = raw.as_object_mut() else {
        return false;
    };
    let mut changed = false;

    // 1. Legacy CoPaw -> QwenPaw backend name normalization.
    if root.get("backend").and_then(Value::as_str) == Some("copaw") {
        root.insert("backend".to_string(), Value::String("qwenpaw".to_string()));
        changed = true;
    }

    // 2. Legacy single `project_dir` -> `project_dirs` list migration on agent profiles.
    if let Some(proj_dir) = root.get("project_dir").and_then(Value::as_str) {
        let proj_dir = proj_dir.trim().to_string();
        let needs_seed = match root.get("project_dirs").and_then(Value::as_array) {
            None => !proj_dir.is_empty(),
            Some(arr) => arr.is_empty() && !proj_dir.is_empty(),
        };
        if needs_seed {
            root.insert(
                "project_dirs".to_string(),
                json!([{ "path": proj_dir, "label": Value::Null }]),
            );
            changed = true;
        }
    }

    // 3. Legacy `inbox_push_enabled` fanout into ReMeLightMemoryConfig granular push flags.
    changed |= migrate_reme_inbox_push(root);

    // 4. Legacy global config missing `agents.profiles["default"]` entry when single-agent config.
    if let Some(agents) = root.get_mut("agents").and_then(Value::as_object_mut) {
        changed |= migrate_reme_inbox_push(agents);
        if let Some(running) = agents.get_mut("running").and_then(Value::as_object_mut) {
            changed |= migrate_reme_inbox_push(running);
        }
        let has_profiles = agents
            .get("profiles")
            .and_then(Value::as_object)
            .is_some_and(|p| !p.is_empty());
        if !has_profiles {
            if let Some(active) = agents.get("active_agent").and_then(Value::as_str) {
                if active.is_empty() {
                    agents.insert(
                        "active_agent".to_string(),
                        Value::String("default".to_string()),
                    );
                    changed = true;
                }
            }
        }
    }

    // 5. Channel display field migration (`show_tool_details` -> channel `show_tool_calls` if missing).
    if let Some(show_details) = root.get("show_tool_details").and_then(Value::as_bool) {
        if let Some(channels) = root.get_mut("channels").and_then(Value::as_object_mut) {
            for (_ch_name, ch_val) in channels.iter_mut() {
                if let Some(ch_obj) = ch_val.as_object_mut() {
                    if !ch_obj.contains_key("show_tool_calls") {
                        ch_obj.insert("show_tool_calls".to_string(), Value::Bool(show_details));
                        changed = true;
                    }
                    if !ch_obj.contains_key("show_tool_results") {
                        ch_obj.insert("show_tool_results".to_string(), Value::Bool(show_details));
                        changed = true;
                    }
                }
            }
        }
    }

    changed
}

fn migrate_reme_inbox_push(obj: &mut Map<String, Value>) -> bool {
    let mut changed = false;
    if let Some(reme) = obj
        .get_mut("reme_light_memory_config")
        .and_then(Value::as_object_mut)
    {
        if let Some(legacy_flag) = reme.remove("inbox_push_enabled").and_then(|v| v.as_bool()) {
            for key in [
                "auto_memory_inbox_push_enabled",
                "auto_dream_inbox_push_enabled",
                "daily_paper_inbox_push_enabled",
                "auto_fin_inbox_push_enabled",
            ] {
                reme.entry(key.to_string())
                    .or_insert(Value::Bool(legacy_flag));
            }
            changed = true;
        }
    }
    if let Some(running) = obj.get_mut("running").and_then(Value::as_object_mut) {
        changed |= migrate_reme_inbox_push(running);
    }
    changed
}

/// Recursively encrypt all known non-empty plaintext secret fields in `value` using `cipher`.
pub fn encrypt_config_secrets(value: &mut Value, cipher: &dyn ValueCipher) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if SECRET_FIELD_KEYS.contains(&k.as_str()) {
                    if let Value::String(s) = v {
                        if !s.is_empty() && !cipher.is_encrypted(s) {
                            *s = cipher.encrypt(s)?;
                        }
                    }
                } else {
                    encrypt_config_secrets(v, cipher)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                encrypt_config_secrets(item, cipher)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Recursively decrypt all encrypted secret fields in `value` using `cipher`.
pub fn decrypt_config_secrets(value: &mut Value, cipher: &dyn ValueCipher) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if SECRET_FIELD_KEYS.contains(&k.as_str()) {
                    if let Value::String(s) = v {
                        if !s.is_empty() && cipher.is_encrypted(s) {
                            *s = cipher.decrypt(s)?;
                        }
                    }
                } else {
                    decrypt_config_secrets(v, cipher)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                decrypt_config_secrets(item, cipher)?;
            }
        }
        _ => {}
    }
    Ok(())
}
