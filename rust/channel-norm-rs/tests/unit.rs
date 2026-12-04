use channel_norm_rs::port::{normalize_channel_fields, strip_trailing_slash};
use serde_json::json;

#[test]
fn test_strip_and_normalize() {
    assert_eq!(
        strip_trailing_slash("https://a.b///".into()).ok(),
        Some("https://a.b".into())
    );
    let schema = json!({
        "properties": {
            "homeserver": {"type": "string", "x-qwenpaw-normalizer": "strip_trailing_slash"}
        }
    });
    assert_eq!(
        normalize_channel_fields(schema, json!({"homeserver": "https://m.org/"})).ok(),
        Some(json!({"homeserver": "https://m.org"}))
    );
}
