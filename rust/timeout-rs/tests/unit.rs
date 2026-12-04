use serde_json::json;
use timeout_rs::port::{parse_positive_timeout_seconds, resolve_stream_task_timeout};

#[test]
fn test_timeout_parsing() {
    assert_eq!(
        parse_positive_timeout_seconds(json!("45"), "timeout".into()).ok(),
        Some(json!(45))
    );
    assert!(parse_positive_timeout_seconds(json!(true), "timeout".into()).is_err());
    assert!(parse_positive_timeout_seconds(json!(0.5), "timeout".into()).is_err());
    assert_eq!(
        resolve_stream_task_timeout(json!(null), "timeout".into(), None).ok(),
        Some(json!(3600))
    );
}
