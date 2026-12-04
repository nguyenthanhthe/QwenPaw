#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::sync::Arc;

use qwenpaw_config::{
    channel_schemas, channel_types, detect_system_timezone, is_valid_timezone,
    migrate_raw_config_value, normalize_channel_fields, normalize_tz, sanitize_agent_id,
    strip_trailing_slash, validate_agent_id, ActiveHoursConfig, AgentProfileConfig, Config,
    ConfigStore, HeartbeatConfig, ThinkingLevel,
};
use qwenpaw_types::Result;
use qwenpaw_utils::envs::ValueCipher;
use serde_json::{json, Value};
use tempfile::tempdir;

struct MockPrefixCipher;

impl ValueCipher for MockPrefixCipher {
    fn is_encrypted(&self, value: &str) -> bool {
        value.starts_with("ENC:")
    }

    fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(format!("ENC:{plaintext}"))
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        Ok(stored.strip_prefix("ENC:").unwrap_or(stored).to_string())
    }
}

#[test]
fn heartbeat_camel_case_and_snake_case_parity() {
    let hb = HeartbeatConfig {
        enabled: true,
        every: "30m".to_string(),
        target: "inbox".to_string(),
        timeout_seconds: 180,
        active_hours: Some(ActiveHoursConfig {
            start: "09:00".to_string(),
            end: "21:00".to_string(),
        }),
    };
    let val = serde_json::to_value(&hb).unwrap();
    assert_eq!(val["timeoutSeconds"], 180);
    assert_eq!(val["activeHours"]["start"], "09:00");
    assert!(val.get("timeout_seconds").is_none());

    // Deserializing snake_case alias must also work (`populate_by_name=True`).
    let from_snake: HeartbeatConfig = serde_json::from_value(json!({
        "enabled": true,
        "every": "1h",
        "target": "main",
        "timeout_seconds": 450,
        "active_hours": { "start": "08:00", "end": "22:00" }
    }))
    .unwrap();
    assert_eq!(from_snake.timeout_seconds, 450);
    assert_eq!(
        from_snake.active_hours.as_ref().unwrap().end.as_str(),
        "22:00"
    );
}

#[test]
fn channels_defaults_types_schemas_and_normalizers() {
    let cfg = Config::default();
    assert!(cfg.channels.console.base.enabled);
    assert!(!cfg.channels.dingtalk.base.enabled);
    assert!(cfg.channels.slack.base.require_mention);
    assert!(!cfg.channels.feishu.base.require_mention);
    assert_eq!(cfg.channels.feishu.domain, "feishu");
    assert_eq!(cfg.channels.onebot.ws_port, 6199);
    assert_eq!(cfg.channels.sip.sip_port, 5061);

    let types = channel_types();
    assert!(types.len() >= 19);
    assert!(types.contains(&"console"));
    assert!(types.contains(&"dingtalk"));
    assert!(types.contains(&"azure_bot"));

    let schemas = channel_schemas();
    let matrix_schema = schemas.get("matrix").expect("matrix schema");
    let normalized = normalize_channel_fields(
        matrix_schema,
        json!({ "homeserver": "https://matrix.example.com///" }),
    )
    .unwrap();
    assert_eq!(normalized["homeserver"], "https://matrix.example.com");
    assert_eq!(strip_trailing_slash("https://a.test///"), "https://a.test");

    // Unknown normalizer error parity with `channel-norm-rs`.
    let bad_schema = json!({
        "properties": {
            "url": { "type": "string", "x-qwenpaw-normalizer": "unknown_norm" }
        }
    });
    assert!(normalize_channel_fields(&bad_schema, json!({ "url": "x" })).is_err());
}

#[test]
fn timezone_aliases_validation_and_detection() {
    assert_eq!(
        normalize_tz("Asia/Beijing").as_deref(),
        Some("Asia/Shanghai")
    );
    assert_eq!(normalize_tz("PRC").as_deref(), Some("Asia/Shanghai"));
    assert_eq!(normalize_tz("Europe/Kiev").as_deref(), Some("Europe/Kyiv"));
    assert_eq!(normalize_tz("UTC").as_deref(), Some("UTC"));
    assert!(is_valid_timezone("America/New_York"));
    assert!(!is_valid_timezone("Mars/Olympus_Mons"));

    let detected = detect_system_timezone();
    assert!(is_valid_timezone(&detected));
}

#[test]
fn agent_id_sanitization_and_validation() {
    assert_eq!(sanitize_agent_id("  my-agent_1  "), "my-agent_1");
    let existing = HashSet::from(["existing-agent".to_string()]);
    assert!(validate_agent_id("my-agent_1", &existing).is_ok());
    assert!(validate_agent_id("a", &existing).is_err()); // too short
    assert!(validate_agent_id("default", &existing).is_err()); // reserved
    assert!(validate_agent_id("existing-agent", &existing).is_err()); // duplicate
    assert!(validate_agent_id("-badstart", &existing).is_err());
    assert!(validate_agent_id("badend_", &existing).is_err());
    assert!(validate_agent_id("has space", &existing).is_err());
}

#[test]
fn upstream_python_config_and_agent_profile_json_roundtrip() {
    let upstream_agent_json = json!({
        "id": "default",
        "name": "Default",
        "description": "Primary assistant",
        "workspace_dir": "/tmp/ws",
        "project_dir": "/tmp/proj",
        "project_dirs": [],
        "backend": "copaw",
        "backend_settings": {},
        "template_id": null,
        "channels": null,
        "mcp": null,
        "heartbeat": {
            "enabled": true,
            "every": "6h",
            "target": "main",
            "timeoutSeconds": 300,
            "activeHours": { "start": "08:00", "end": "22:00" }
        },
        "last_dispatch": null,
        "running": {
            "max_iters": 100,
            "loop": {
                "iteration": { "enabled": true, "max_iterations": null },
                "doom_loop": { "enabled": true, "window_size": 3, "similarity_threshold": 1.0, "in_loop_modes": false },
                "rubric": { "enabled": false, "use_decision_model": false, "max_interventions": 1, "in_loop_modes": false },
                "goal": { "max_iterations": 20, "max_tokens": 0 },
                "mission": { "max_iterations": 20, "max_retries_per_story": 3 }
            },
            "reme_light_memory_config": {
                "inbox_push_enabled": false,
                "auto_memory_interval": 5
            }
        },
        "thinking_level": "medium",
        "thinking_budget": 2048,
        "language": "en",
        "approval_level": "AUTO"
    });

    let mut migrated = upstream_agent_json;
    assert!(migrate_raw_config_value(&mut migrated));
    assert_eq!(migrated["backend"], "qwenpaw");
    assert_eq!(migrated["project_dirs"][0]["path"], "/tmp/proj");
    assert_eq!(
        migrated["running"]["reme_light_memory_config"]["auto_memory_inbox_push_enabled"],
        false
    );

    let profile: AgentProfileConfig = serde_json::from_value(migrated).unwrap();
    assert_eq!(profile.thinking_level, ThinkingLevel::Medium);
    assert_eq!(profile.thinking_budget, Some(2048));
    assert_eq!(profile.running.loop_config.goal.max_iterations, 20);

    // Re-serialize and confirm `"loop"` wire key and `"timeoutSeconds"` preserved.
    let re = serde_json::to_value(&profile).unwrap();
    assert!(re["running"].get("loop").is_some());
    assert_eq!(re["heartbeat"]["timeoutSeconds"], 300);
}

#[test]
fn config_store_atomic_persistence_and_cipher_encryption() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path()).with_cipher(Arc::new(MockPrefixCipher));

    // Default load when config.json does not exist yet.
    let mut cfg = store.load_config().unwrap();
    cfg.channels.telegram.bot_token = "12345:secret-token".to_string();
    cfg.channels.dingtalk.client_secret = "dt-secret".to_string();
    cfg.user_timezone = "Asia/Shanghai".to_string();
    store.save_config(&cfg).unwrap();

    // Verify raw on-disk JSON has encrypted secrets, NOT plaintext!
    let raw_disk: Value =
        serde_json::from_str(&fs::read_to_string(store.config_path()).unwrap()).unwrap();
    assert_eq!(
        raw_disk["channels"]["telegram"]["bot_token"],
        "ENC:12345:secret-token"
    );
    assert_eq!(
        raw_disk["channels"]["dingtalk"]["client_secret"],
        "ENC:dt-secret"
    );

    // Loading back transparently decrypts secrets.
    let loaded = store.load_config().unwrap();
    assert_eq!(loaded.channels.telegram.bot_token, "12345:secret-token");
    assert_eq!(loaded.channels.dingtalk.client_secret, "dt-secret");
    assert_eq!(loaded.user_timezone, "Asia/Shanghai");

    // `write_last_api` / `read_last_api` + `update_last_dispatch` / `read_last_dispatch`.
    store.write_last_api("127.0.0.1", 8088).unwrap();
    assert_eq!(
        store.read_last_api().unwrap(),
        Some(("127.0.0.1".to_string(), 8088))
    );

    let ws = dir.path().join("workspaces/default");
    let mut ap = AgentProfileConfig::new("default", "Default", ws.to_string_lossy());
    ap.description = "Stored profile".to_string();
    store.save_agent_config(&ws, &ap).unwrap();
    store
        .update_last_dispatch("telegram", "u1", "s1", Some(&ws), Some("default"))
        .unwrap();
    let disp = store
        .read_last_dispatch(Some(&ws), Some("default"))
        .unwrap()
        .unwrap();
    assert_eq!(disp.channel, "telegram");
    assert_eq!(disp.session_id, "s1");
}

#[test]
fn live_upstream_python_default_dumps_deserialize_cleanly() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/upstream_defaults.json")).unwrap();

    // Deserialize real upstream Python Config().model_dump(mode="json", by_alias=True).
    let py_cfg_val = fixture["config"].clone();
    let cfg: Config = serde_json::from_value(py_cfg_val.clone()).unwrap();
    let rt_cfg_val = serde_json::to_value(&cfg).unwrap();
    for key in py_cfg_val.as_object().unwrap().keys() {
        assert!(
            rt_cfg_val.as_object().unwrap().contains_key(key),
            "missing top-level Config key '{key}' after Rust round-trip"
        );
    }
    for ch_key in py_cfg_val["channels"].as_object().unwrap().keys() {
        assert!(
            rt_cfg_val["channels"]
                .as_object()
                .unwrap()
                .contains_key(ch_key),
            "missing channel key '{ch_key}' after Rust round-trip"
        );
    }
    assert!(cfg.channels.console.base.enabled);
    assert!(cfg.channels.slack.base.require_mention);
    assert!(cfg.channels.extra.is_empty());

    // Deserialize real upstream Python AgentProfileConfig().model_dump(mode="json", by_alias=True).
    let py_ap_val = fixture["agent_profile"].clone();
    let ap: AgentProfileConfig = serde_json::from_value(py_ap_val.clone()).unwrap();
    let rt_ap_val = serde_json::to_value(&ap).unwrap();
    for key in py_ap_val.as_object().unwrap().keys() {
        assert!(
            rt_ap_val.as_object().unwrap().contains_key(key),
            "missing top-level AgentProfileConfig key '{key}' after Rust round-trip"
        );
    }
    assert_eq!(ap.id, "default");
    assert_eq!(ap.backend, "qwenpaw");
    assert_eq!(ap.running.max_iters, 100);
    assert_eq!(ap.running.loop_config.doom_loop.stages.len(), 2);
}
