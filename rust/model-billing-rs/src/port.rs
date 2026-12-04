//! The Rust port of `src/qwenpaw/providers/model_billing.py`.

#![forbid(unsafe_code)]

use serde_json::{Map, Value};

const NON_DICT: &[&str] = &[
    "$tuple", "$set", "$bytes", "$path", "$int", "$float", "$num", "$utf16", "$cycle",
];

fn as_dict(v: &Value) -> Option<&Map<String, Value>> {
    let Value::Object(m) = v else {
        return None;
    };
    let is_marker = (m.len() == 1
        && m.keys()
            .next()
            .is_some_and(|k| NON_DICT.contains(&k.as_str())))
        || (m.len() == 2 && m.contains_key("$object") && m.contains_key("attrs"));
    (!is_marker).then_some(m)
}

fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf" } else { "-inf" }.into();
    }
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{:e}", x.abs());
    let (mant, exp_s) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i64 = exp_s.parse().unwrap_or(0);
    if (-4..16).contains(&exp) {
        let s = x.to_string();
        return if s.contains('.') { s } else { format!("{s}.0") };
    }
    let sign = if x.is_sign_negative() { "-" } else { "" };
    let es = if exp < 0 { '-' } else { '+' };
    format!("{sign}{mant}e{es}{:02}", exp.abs())
}

fn py_quote(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let body: String = s
        .chars()
        .map(|c| match c {
            '\\' | '\n' | '\r' | '\t' => c.escape_default().to_string(),
            c if c == q => format!("\\{c}"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => format!("\\x{:02x}", c as u32),
            c => c.to_string(),
        })
        .collect();
    format!("{q}{body}{q}")
}

fn py_fmt(v: &Value, repr: bool) -> String {
    if let Value::Number(n) = v
        && !n.is_f64()
    {
        return n.to_string();
    }
    if let Some(x) = crate::js::as_number(v) {
        return py_float(x);
    }
    let join = |xs: &[Value]| {
        xs.iter()
            .map(|x| py_fmt(x, true))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::String(s) if repr => py_quote(s),
        Value::String(s) => s.clone(),
        Value::Array(a) => format!("[{}]", join(a)),
        Value::Object(m) => {
            if let (1, Some((k, inner))) = (m.len(), m.iter().next()) {
                let arr = inner.as_array().map(Vec::as_slice).unwrap_or_default();
                let s = inner.as_str().unwrap_or_default();
                match k.as_str() {
                    "$int" | "$path" => return s.into(),
                    "$float" => return s.parse().map_or_else(|_| "nan".into(), py_float),
                    "$tuple" => {
                        return format!("({}{})", join(arr), if arr.len() == 1 { "," } else { "" });
                    }
                    "$set" => {
                        return if arr.is_empty() {
                            "set()".into()
                        } else {
                            format!("{{{}}}", join(arr))
                        };
                    }
                    _ => {}
                }
            }
            let pairs: Vec<_> = m
                .iter()
                .map(|(k, x)| format!("{}: {}", py_quote(k), py_fmt(x, true)))
                .collect();
            format!("{{{}}}", pairs.join(", "))
        }
        Value::Number(n) => n.to_string(),
    }
}

fn dec_str_sign(raw: &str) -> Option<i8> {
    let cleaned = raw.trim().replace('_', "");
    let neg = cleaned.starts_with('-');
    let rest = cleaned.strip_prefix(['+', '-']).unwrap_or(&cleaned);
    let (mant, exp) = rest
        .find(['e', 'E'])
        .map_or((rest, None), |i| (&rest[..i], Some(&rest[i + 1..])));
    let digs = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let (ip, fp) = mant.split_once('.').unwrap_or((mant, ""));
    if (ip.is_empty() && fp.is_empty())
        || (!ip.is_empty() && !digs(ip))
        || (!fp.is_empty() && !digs(fp))
    {
        return None;
    }
    if let Some(e) = exp {
        let d = e.strip_prefix(['+', '-']).unwrap_or(e);
        if !digs(d) || d.parse::<i128>().ok()? > 999_999_999_999_999_999 {
            return None;
        }
    }
    Some(if !mant.bytes().any(|b| matches!(b, b'1'..=b'9')) {
        0
    } else if neg {
        -1
    } else {
        1
    })
}

fn dec_sign(v: &Value) -> Result<Option<i8>, String> {
    if let Some(x) = crate::js::as_number(v) {
        return Ok(x.is_finite().then_some(if x > 0.0 {
            1
        } else if x < 0.0 {
            -1
        } else {
            0
        }));
    }
    match v {
        Value::String(s) => Ok(dec_str_sign(s)),
        Value::Bool(b) => Ok(Some(i8::from(*b))),
        Value::Object(m) if m.len() == 1 && m.contains_key("$int") => {
            Ok(m["$int"].as_str().and_then(dec_str_sign))
        }
        Value::Object(m) if m.len() == 1 && m.contains_key("$tuple") => Ok(None),
        _ => Err("TypeError: conversion to Decimal is not supported".into()),
    }
}

/// Port of `normalize_pricing` (`src/qwenpaw/providers/model_billing.py:11`).
pub fn normalize_pricing(value: Value) -> Result<Value, String> {
    let Some(map) = as_dict(&value) else {
        return Ok(Value::Object(Map::new()));
    };
    let mut out = Map::new();
    if map.len() == 1
        && let Some(pairs) = map.get("$dict").and_then(Value::as_array)
    {
        for p in pairs {
            if let Some([k, c]) = p.as_array().map(Vec::as_slice)
                && !c.is_null()
            {
                out.insert(py_fmt(k, false), Value::String(py_fmt(c, false)));
            }
        }
    } else {
        for (k, c) in map {
            if !c.is_null() {
                out.insert(k.clone(), Value::String(py_fmt(c, false)));
            }
        }
    }
    Ok(Value::Object(out))
}

/// Port of `classify_pricing` (`src/qwenpaw/providers/model_billing.py:20`).
pub fn classify_pricing(pricing: Value, free_flag: Option<Value>) -> Result<Value, String> {
    let map = as_dict(&pricing).ok_or("AttributeError: object has no attribute 'items'")?;
    let (mut pos, mut invalid) = (false, false);
    for (k, v) in map {
        if k != "discount" {
            match dec_sign(v)? {
                Some(1) => pos = true,
                Some(0) => {}
                _ => invalid = true,
            }
        }
    }
    let flag = free_flag.as_ref().and_then(Value::as_bool);
    let label = if pos || flag == Some(false) {
        "paid"
    } else if flag == Some(true)
        || (!invalid && map.contains_key("prompt") && map.contains_key("completion"))
    {
        "free"
    } else {
        "unknown"
    };
    Ok(Value::String(label.into()))
}
