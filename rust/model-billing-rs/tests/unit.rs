use model_billing_rs::port::{classify_pricing, normalize_pricing};
use serde_json::json;

#[test]
fn test_normalize_and_classify() {
    assert_eq!(normalize_pricing(json!(null)).ok(), Some(json!({})));
    assert_eq!(
        normalize_pricing(json!({"prompt": 0, "completion": 1.0, "x": null})).ok(),
        Some(json!({"prompt": "0", "completion": "1.0"}))
    );
    assert_eq!(
        classify_pricing(json!({"prompt": "0", "completion": "0"}), None).ok(),
        Some(json!("free"))
    );
    assert_eq!(
        classify_pricing(json!({"prompt": "0", "completion": "1"}), Some(json!(true))).ok(),
        Some(json!("paid"))
    );
    assert_eq!(
        classify_pricing(json!({"prompt": "NaN", "completion": "0"}), None).ok(),
        Some(json!("unknown"))
    );
}
