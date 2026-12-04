//! The Rust port of `src/qwenpaw/config/channel_normalizers.py`.

#![forbid(unsafe_code)]

use serde_json::{Map, Value};

const NORMALIZER_MARKER: &str = "x-qwenpaw-normalizer";
const NON_DICT: &[&str] = &[
    "$tuple", "$set", "$bytes", "$path", "$int", "$float", "$num", "$utf16", "$cycle",
];

fn as_dict(v: &Value) -> Option<&Map<String, Value>> {
    let Value::Object(m) = v else {
        return None;
    };
    let marker = (m.len() == 1
        && m.keys()
            .next()
            .is_some_and(|k| NON_DICT.contains(&k.as_str())))
        || (m.len() == 2 && m.contains_key("$object") && m.contains_key("attrs"));
    (!marker).then_some(m)
}

fn map_get<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if m.len() == 1
        && let Some(pairs) = m.get("$dict").and_then(Value::as_array)
    {
        return pairs.iter().find_map(|p| {
            let [k, val] = p.as_array()?.as_slice() else {
                return None;
            };
            (k.as_str() == Some(key)).then_some(val)
        });
    }
    m.get(key)
}

fn resolve_normalizer(schema: &Value) -> Result<bool, String> {
    let Some(m) = as_dict(schema) else {
        return Ok(false);
    };
    let Some(name_val) = map_get(m, NORMALIZER_MARKER) else {
        return Ok(false);
    };
    if name_val.as_str() != Some("strip_trailing_slash") {
        return Err("ValueError: Unknown channel field normalizer".into());
    }
    if map_get(m, "type").and_then(Value::as_str) != Some("string") {
        return Err("ValueError: Channel field normalizer requires a string schema".into());
    }
    Ok(true)
}

fn dict_from(values: Value) -> Result<Map<String, Value>, String> {
    if let Some(m) = as_dict(&values) {
        if m.len() == 1
            && let Some(pairs) = m.get("$dict").and_then(Value::as_array)
        {
            return Ok(pairs
                .iter()
                .filter_map(|p| {
                    let [k, v] = p.as_array()?.as_slice() else {
                        return None;
                    };
                    Some((k.as_str()?.to_string(), v.clone()))
                })
                .collect());
        }
        return Ok(m.clone());
    }
    match values {
        Value::Array(items) => {
            let mut out = Map::new();
            for item in items {
                match item {
                    Value::Array(mut p) if p.len() == 2 => {
                        let v = p.pop().unwrap_or(Value::Null);
                        let k = p.pop().unwrap_or(Value::Null);
                        out.insert(k.as_str().ok_or("TypeError: key")?.into(), v);
                    }
                    Value::String(s) if s.chars().count() == 2 => {
                        let mut cs = s.chars();
                        if let (Some(k), Some(v)) = (cs.next(), cs.next()) {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        }
                    }
                    Value::Array(_) | Value::String(_) => {
                        return Err("ValueError: length 2 required".into());
                    }
                    _ => return Err("TypeError: cannot convert element".into()),
                }
            }
            Ok(out)
        }
        Value::String(s) if s.is_empty() => Ok(Map::new()),
        Value::String(_) => Err("ValueError: length 2 required".into()),
        _ => Err("TypeError: object is not iterable".into()),
    }
}

/// Port of `strip_trailing_slash` (`src/qwenpaw/config/channel_normalizers.py:14`).
pub fn strip_trailing_slash(value: String) -> Result<String, String> {
    Ok(value.trim_end_matches('/').to_string())
}

/// Port of `normalize_channel_fields` (`src/qwenpaw/config/channel_normalizers.py:34`).
pub fn normalize_channel_fields(schema: Value, values: Value) -> Result<Value, String> {
    let mut result = dict_from(values)?;
    let smap = as_dict(&schema).ok_or("AttributeError: object has no attribute 'get'")?;
    let empty = Value::Object(Map::new());
    let props = as_dict(map_get(smap, "properties").unwrap_or(&empty))
        .ok_or("AttributeError: object has no attribute 'items'")?;
    for (name, field) in props {
        if resolve_normalizer(field)?
            && let Some(existing) = result.get_mut(name)
        {
            let s = existing.as_str().ok_or("AttributeError: no 'rstrip'")?;
            *existing = Value::String(s.trim_end_matches('/').to_string());
        }
    }
    Ok(Value::Object(result))
}
