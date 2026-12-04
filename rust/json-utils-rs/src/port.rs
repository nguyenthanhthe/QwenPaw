//! The Rust port of `src/qwenpaw/utils/json_utils.py`.

#![forbid(unsafe_code)]

use serde_json::{Deserializer, Map, Value};

/// Port of `safe_json_loads` (`src/qwenpaw/utils/json_utils.py:12`).
///
/// `filepath` defaults to `""` in the source and is only used for warning logs.
pub fn safe_json_loads(content: String, _filepath: String) -> Result<Value, String> {
    if let Ok(value) = serde_json::from_str::<Value>(&content) {
        return Ok(match value {
            Value::Object(map) => Value::Object(map),
            _ => Value::Object(Map::new()),
        });
    }

    let trimmed = content.trim_start_matches([' ', '\t', '\n', '\r']);
    if !trimmed.starts_with('{') {
        return Ok(Value::Object(Map::new()));
    }

    let mut stream = Deserializer::from_str(trimmed).into_iter::<Value>();
    if let Some(Ok(Value::Object(map))) = stream.next() {
        return Ok(Value::Object(map));
    }

    Ok(Value::Object(Map::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_valid_recovers_trailing_and_rejects_corrupt() {
        assert_eq!(
            safe_json_loads(r#"{"a": 1}"#.into(), "".into()),
            Ok(json!({"a": 1}))
        );
        assert_eq!(
            safe_json_loads(r#"  {"a": 1} trailing"#.into(), "x.json".into()),
            Ok(json!({"a": 1}))
        );
        assert_eq!(
            safe_json_loads(r#"[1, 2] {"a": 1}"#.into(), "".into()),
            Ok(json!({}))
        );
        assert_eq!(safe_json_loads("not json".into(), "".into()), Ok(json!({})));
    }
}
