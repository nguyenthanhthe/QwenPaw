//! The Rust port of `src/qwenpaw/utils/timeout.py`.

#![forbid(unsafe_code)]

use serde_json::{Map, Value};

const DEFAULT_STREAM_TASK_TIMEOUT_SECONDS: i64 = 3600;
const MAX_FLOAT_INT_STR: &str = "179769313486231570814527423731704356798070567525844996598917476803157260780028538760589558632766878171540458953514382464234321326889464182768467546703537516986049910576551282076245490090389328944075868508455133942304583236903222948165808559332123348274797826204144723168738177180919299881250404026184124858368";

fn is_within_float_max(pos_digits: &str) -> bool {
    let trimmed = pos_digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return false;
    }
    trimmed.len() < MAX_FLOAT_INT_STR.len()
        || (trimmed.len() == MAX_FLOAT_INT_STR.len() && trimmed <= MAX_FLOAT_INT_STR)
}

fn clean_py_float_str(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.first() == Some(&b'_') || bytes.last() == Some(&b'_') {
        return None;
    }
    let mut prev = 0u8;
    let mut cleaned = String::with_capacity(s.len());
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if !prev.is_ascii_digit() || !next.is_ascii_digit() {
                return None;
            }
        } else {
            cleaned.push(b as char);
        }
        prev = b;
    }
    cleaned.parse::<f64>().ok()
}

fn float_to_positive_int_value(f: f64, err: &str) -> Result<Value, String> {
    if !f.is_finite() {
        return Err(err.to_string());
    }
    let t = f.trunc();
    if t < 1.0 {
        return Err(err.to_string());
    }
    if t <= 9_007_199_254_740_992.0 {
        return Ok(Value::Number((t as i64).into()));
    }
    let digits = format!("{t:.0}");
    if !is_within_float_max(&digits) {
        return Err(err.to_string());
    }
    let mut m = Map::new();
    m.insert("$int".into(), Value::String(digits));
    Ok(Value::Object(m))
}

fn py_int_convert(val: Value) -> Result<Value, String> {
    match val {
        Value::Bool(b) => Ok(Value::Number(i64::from(b).into())),
        Value::Number(n) if !n.is_f64() => Ok(Value::Number(n)),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if !f.is_finite() {
                return Err("OverflowError: cannot convert float infinity/NaN to integer".into());
            }
            let t = f.trunc();
            if t.abs() <= 9_007_199_254_740_992.0 {
                Ok(Value::Number((t as i64).into()))
            } else {
                let mut m = Map::new();
                m.insert("$int".into(), Value::String(format!("{t:.0}")));
                Ok(Value::Object(m))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Ok(Value::Number(i.into()))
            } else if !trimmed.is_empty()
                && trimmed
                    .strip_prefix(['+', '-'])
                    .unwrap_or(trimmed)
                    .bytes()
                    .all(|b| b.is_ascii_digit())
            {
                let mut m = Map::new();
                m.insert(
                    "$int".into(),
                    Value::String(trimmed.strip_prefix('+').unwrap_or(trimmed).to_string()),
                );
                Ok(Value::Object(m))
            } else {
                Err("ValueError: invalid literal for int()".into())
            }
        }
        Value::Object(m) if m.len() == 1 && m.contains_key("$int") => Ok(Value::Object(m)),
        Value::Object(m) if m.len() == 1 && m.contains_key("$num") => {
            match m.get("$num").and_then(Value::as_str) {
                Some("-0") => Ok(Value::Number(0.into())),
                Some("NaN") => Err("ValueError: cannot convert float NaN to integer".into()),
                _ => Err("OverflowError: cannot convert float infinity to integer".into()),
            }
        }
        Value::Object(m) if m.len() == 1 && m.contains_key("$float") => {
            let f = m
                .get("$float")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(f64::NAN);
            py_int_convert(Value::from(f))
        }
        _ => Err(
            "TypeError: int() argument must be a string, a bytes-like object or a real number"
                .into(),
        ),
    }
}

/// Port of `parse_positive_timeout_seconds` (`src/qwenpaw/utils/timeout.py:29`).
///
/// `field_name` defaults to `"timeout"` in the source.
pub fn parse_positive_timeout_seconds(value: Value, field_name: String) -> Result<Value, String> {
    let err = format!("ValueError: '{field_name}' must be a positive number (seconds)");
    match value {
        Value::Bool(_) => Err(err),
        Value::Number(n) if !n.is_f64() => {
            if let Some(i) = n.as_i64() {
                if i <= 0 {
                    return Err(err);
                }
                return Ok(Value::Number(n));
            }
            if let Some(u) = n.as_u64() {
                if u == 0 {
                    return Err(err);
                }
                return Ok(Value::Number(n));
            }
            Err(err)
        }
        Value::Number(n) => float_to_positive_int_value(n.as_f64().unwrap_or(f64::NAN), &err),
        Value::String(s) => {
            let f = clean_py_float_str(&s).ok_or_else(|| err.clone())?;
            float_to_positive_int_value(f, &err)
        }
        Value::Object(m) if m.len() == 1 && m.contains_key("$int") => {
            let s = m
                .get("$int")
                .and_then(Value::as_str)
                .ok_or_else(|| err.clone())?;
            if s.starts_with('-') || !is_within_float_max(s) {
                return Err(err);
            }
            Ok(Value::Object(m))
        }
        Value::Object(m) if m.len() == 1 && m.contains_key("$float") => {
            let f = m
                .get("$float")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<f64>().ok())
                .ok_or_else(|| err.clone())?;
            float_to_positive_int_value(f, &err)
        }
        _ => Err(err),
    }
}

/// Port of `resolve_stream_task_timeout` (`src/qwenpaw/utils/timeout.py:76`).
///
/// `field_name` defaults to `"timeout"` in the source.
///
/// `default_seconds` defaults to `DEFAULT_STREAM_TASK_TIMEOUT_SECONDS` in the source.
pub fn resolve_stream_task_timeout(
    raw_timeout: Value,
    field_name: String,
    default_seconds: Option<Value>,
) -> Result<Value, String> {
    if raw_timeout.is_null() {
        return match default_seconds {
            None => Ok(Value::Number(DEFAULT_STREAM_TASK_TIMEOUT_SECONDS.into())),
            Some(v) => py_int_convert(v),
        };
    }
    parse_positive_timeout_seconds(raw_timeout, field_name)
}
