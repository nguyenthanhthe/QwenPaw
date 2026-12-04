//! Channel configuration field normalizers matching `src/qwenpaw/config/channel_normalizers.py`
//! and the gated `channel-norm-rs` unit crate.

use qwenpaw_types::{QwenPawError, Result};
use serde_json::{Map, Value};

/// JSON Schema extension key marking a field normalizer.
pub const NORMALIZER_MARKER: &str = "x-qwenpaw-normalizer";

/// Strip any trailing `/` characters from a URL or domain string.
pub fn strip_trailing_slash(value: &str) -> String {
    value.trim_end_matches('/').to_string()
}

fn resolve_normalizer(field_schema: &Value) -> Result<bool> {
    let Some(obj) = field_schema.as_object() else {
        return Ok(false);
    };
    let Some(marker) = obj.get(NORMALIZER_MARKER) else {
        return Ok(false);
    };
    if marker.as_str() != Some("strip_trailing_slash") {
        return Err(QwenPawError::Validation(
            "Unknown channel field normalizer".to_string(),
        ));
    }
    if obj.get("type").and_then(Value::as_str) != Some("string") {
        return Err(QwenPawError::Validation(
            "Channel field normalizer requires a string schema".to_string(),
        ));
    }
    Ok(true)
}

/// Normalize channel configuration `values` according to `x-qwenpaw-normalizer`
/// annotations declared in `schema.properties`.
pub fn normalize_channel_fields(schema: &Value, values: Value) -> Result<Value> {
    let mut map = match values {
        Value::Object(m) => m,
        _ => {
            return Err(QwenPawError::Validation(
                "channel values must be a JSON object".to_string(),
            ))
        }
    };
    let Some(smap) = schema.as_object() else {
        return Err(QwenPawError::Validation(
            "channel schema must be a JSON object".to_string(),
        ));
    };
    let empty = Map::new();
    let props = smap
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);

    for (field_name, field_schema) in props {
        if resolve_normalizer(field_schema)? {
            if let Some(existing) = map.get_mut(field_name) {
                let s = existing.as_str().ok_or_else(|| {
                    QwenPawError::Validation(format!(
                        "channel field '{field_name}' expected string for normalizer"
                    ))
                })?;
                *existing = Value::String(strip_trailing_slash(s));
            }
        }
    }

    Ok(Value::Object(map))
}
