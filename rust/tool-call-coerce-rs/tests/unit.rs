use serde_json::json;
use tool_call_coerce_rs::port::_coerce_tool_input;

#[test]
fn test_coerce_tool_input() {
    let schema = json!({"type": "object", "properties": {"assetInfo": {"type": "string"}, "count": {"type": "integer"}}});
    let res = _coerce_tool_input(
        "{\"assetInfo\": 1.000001, \"count\": 2}".into(),
        Some(schema.clone()),
    )
    .unwrap_or_default();
    assert_eq!(res, "{\"assetInfo\": \"1.000001\", \"count\": 2}");
    let noop = "{\"assetInfo\": \"ok\", \"count\": 2}";
    assert_eq!(
        _coerce_tool_input(noop.into(), Some(schema)).unwrap_or_default(),
        noop
    );
}
