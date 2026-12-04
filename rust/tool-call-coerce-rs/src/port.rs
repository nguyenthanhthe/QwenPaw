//! The Rust port of `src/qwenpaw/agents/utils/tool_call_coerce.py`.

#![forbid(unsafe_code)]

use serde_json::{Map, Value};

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

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Int(String),
    FloatLit(String),
    FloatNum(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn parse_all(s: &'a str) -> Option<JVal> {
        let mut p = Self {
            s,
            b: s.as_bytes(),
            i: 0,
        };
        p.skip_ws();
        let v = p.parse_val(0)?;
        p.skip_ws();
        (p.i == p.b.len()).then_some(v)
    }

    fn parse_val(&mut self, depth: usize) -> Option<JVal> {
        if depth > 128 {
            return None;
        }
        self.skip_ws();
        match *self.b.get(self.i)? {
            b'{' => self.parse_obj(depth + 1),
            b'[' => self.parse_arr(depth + 1),
            b'"' => self.parse_str().map(JVal::Str),
            b't' => self.eat("true").then_some(JVal::Bool(true)),
            b'f' => self.eat("false").then_some(JVal::Bool(false)),
            b'n' => self.eat("null").then_some(JVal::Null),
            b'N' => self.eat("NaN").then_some(JVal::FloatNum(f64::NAN)),
            b'I' => self
                .eat("Infinity")
                .then_some(JVal::FloatNum(f64::INFINITY)),
            b'-' if self.s[self.i..].starts_with("-Infinity") => {
                self.i += 9;
                Some(JVal::FloatNum(f64::NEG_INFINITY))
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => None,
        }
    }

    fn eat(&mut self, kw: &str) -> bool {
        if self.s[self.i..].starts_with(kw) {
            self.i += kw.len();
            true
        } else {
            false
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Option<JVal> {
        self.i += 1;
        self.skip_ws();
        let mut entries: Vec<(String, JVal)> = Vec::new();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(JVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.b.get(self.i) != Some(&b'"') {
                return None;
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.b.get(self.i) != Some(&b':') {
                return None;
            }
            self.i += 1;
            let val = self.parse_val(depth)?;
            if let Some(slot) = entries.iter_mut().find(|(k, _)| k == &key) {
                slot.1 = val;
            } else {
                entries.push((key, val));
            }
            self.skip_ws();
            match *self.b.get(self.i)? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(JVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_arr(&mut self, depth: usize) -> Option<JVal> {
        self.i += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Some(JVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match *self.b.get(self.i)? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(JVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_str(&mut self) -> Option<String> {
        let start = self.i;
        self.i += 1;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'"' => {
                    self.i += 1;
                    return serde_json::from_str::<String>(&self.s[start..self.i]).ok();
                }
                b'\\' => self.i += 2,
                0x00..=0x1f => return None,
                _ => self.i += 1,
            }
        }
        None
    }

    fn parse_num(&mut self) -> Option<JVal> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match *self.b.get(self.i)? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        let mut is_float = false;
        if self.b.get(self.i) == Some(&b'.') {
            is_float = true;
            self.i += 1;
            let dstart = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == dstart {
                return None;
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            is_float = true;
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let estart = self.i;
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.i == estart {
                return None;
            }
        }
        let raw = self.s[start..self.i].to_string();
        Some(if is_float {
            JVal::FloatLit(raw)
        } else {
            JVal::Int(raw)
        })
    }
}

fn json_types_of(v: &JVal) -> &'static [&'static str] {
    match v {
        JVal::Bool(_) => &["boolean"],
        JVal::Int(_) => &["integer", "number"],
        JVal::FloatLit(raw) => match raw.parse::<f64>() {
            Ok(f) if f.is_finite() && f.fract() == 0.0 => &["number", "integer"],
            _ => &["number"],
        },
        JVal::FloatNum(f) => {
            if f.is_finite() && f.fract() == 0.0 {
                &["number", "integer"]
            } else {
                &["number"]
            }
        }
        JVal::Str(_) => &["string"],
        JVal::Null => &["null"],
        JVal::Obj(_) => &["object"],
        JVal::Arr(_) => &["array"],
    }
}

fn schema_accepts(v: &JVal, schema: Option<&Value>) -> bool {
    let Some(s) = schema else {
        return true;
    };
    if let Some(b) = s.as_bool() {
        return b;
    }
    let Some(map) = as_dict(s) else {
        return true;
    };
    if let Some(decl) = map.get("type") {
        let types = json_types_of(v);
        if let Some(t) = decl.as_str() {
            return types.contains(&t);
        }
        if let Some(arr) = decl.as_array() {
            return arr
                .iter()
                .filter_map(Value::as_str)
                .any(|t| types.contains(&t));
        }
    }
    for comb in ["anyOf", "oneOf"] {
        if let Some(branches) = map.get(comb).and_then(Value::as_array)
            && !branches.is_empty()
        {
            return branches.iter().any(|b| schema_accepts(v, Some(b)));
        }
    }
    if let Some(branches) = map.get("allOf").and_then(Value::as_array)
        && !branches.is_empty()
    {
        return branches.iter().all(|b| schema_accepts(v, Some(b)));
    }
    true
}

fn schema_permits_string(schema: Option<&Value>) -> bool {
    let Some(map) = schema.and_then(as_dict) else {
        return false;
    };
    if let Some(decl) = map.get("type") {
        if decl.as_str() == Some("string") {
            return true;
        }
        if decl
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("string")))
        {
            return true;
        }
    }
    for comb in ["anyOf", "oneOf"] {
        if let Some(branches) = map.get(comb).and_then(Value::as_array)
            && !branches.is_empty()
        {
            return branches.iter().any(|b| schema_permits_string(Some(b)));
        }
    }
    false
}

fn coerce_node(v: JVal, schema: Option<&Value>) -> (JVal, bool) {
    match v {
        JVal::Obj(entries) => {
            let props = schema
                .and_then(as_dict)
                .and_then(|m| m.get("properties"))
                .and_then(as_dict);
            let mut coerced = false;
            let mut out = Vec::with_capacity(entries.len());
            for (k, sub) in entries {
                let sub_schema = props.and_then(|p| p.get(&k));
                let (new_sub, c) = coerce_node(sub, sub_schema);
                coerced |= c;
                out.push((k, new_sub));
            }
            (JVal::Obj(out), coerced)
        }
        JVal::Arr(items) => {
            let item_schema = schema
                .and_then(as_dict)
                .and_then(|m| m.get("items"))
                .filter(|v| as_dict(v).is_some());
            let mut coerced = false;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (new_item, c) = coerce_node(item, item_schema);
                coerced |= c;
                out.push(new_item);
            }
            (JVal::Arr(out), coerced)
        }
        JVal::FloatLit(raw) => {
            let probe = JVal::FloatLit(raw.clone());
            if !schema_accepts(&probe, schema) && schema_permits_string(schema) {
                (JVal::Str(raw), true)
            } else {
                (
                    JVal::FloatNum(raw.parse::<f64>().unwrap_or(f64::NAN)),
                    false,
                )
            }
        }
        JVal::Bool(b) => {
            if !schema_accepts(&JVal::Bool(b), schema) && schema_permits_string(schema) {
                (JVal::Str(if b { "true" } else { "false" }.into()), true)
            } else {
                (JVal::Bool(b), false)
            }
        }
        JVal::Int(raw) => {
            let probe = JVal::Int(raw.clone());
            if !schema_accepts(&probe, schema) && schema_permits_string(schema) {
                (JVal::Str(raw), true)
            } else {
                (JVal::Int(raw), false)
            }
        }
        JVal::FloatNum(f) => {
            if !schema_accepts(&JVal::FloatNum(f), schema) && schema_permits_string(schema) {
                (JVal::Str(py_float_str(f)), true)
            } else {
                (JVal::FloatNum(f), false)
            }
        }
        other => (other, false),
    }
}

fn py_float_str(x: f64) -> String {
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

fn py_json_dumps(v: &JVal, out: &mut String) {
    match v {
        JVal::Null => out.push_str("null"),
        JVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JVal::Int(raw) => out.push_str(raw),
        JVal::FloatLit(raw) => out.push_str(raw),
        JVal::FloatNum(f) => {
            if f.is_nan() {
                out.push_str("NaN");
            } else if f.is_infinite() {
                out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
            } else {
                out.push_str(&py_float_str(*f));
            }
        }
        JVal::Str(s) => {
            if let Ok(enc) = serde_json::to_string(s) {
                out.push_str(&enc);
            }
        }
        JVal::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_json_dumps(item, out);
            }
            out.push(']');
        }
        JVal::Obj(entries) => {
            out.push('{');
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                if let Ok(ek) = serde_json::to_string(k) {
                    out.push_str(&ek);
                }
                out.push_str(": ");
                py_json_dumps(val, out);
            }
            out.push('}');
        }
    }
}

/// Port of `_coerce_tool_input` (`src/qwenpaw/agents/utils/tool_call_coerce.py:207`).
pub fn _coerce_tool_input(input_str: String, schema: Option<Value>) -> Result<String, String> {
    if input_str.is_empty() || schema.as_ref().and_then(as_dict).is_none() {
        return Ok(input_str);
    }
    let Some(parsed) = Parser::parse_all(&input_str) else {
        return Ok(input_str);
    };
    if !matches!(parsed, JVal::Obj(_)) {
        return Ok(input_str);
    }
    let (coerced_val, coerced) = coerce_node(parsed, schema.as_ref());
    if !coerced {
        return Ok(input_str);
    }
    let mut out = String::with_capacity(input_str.len() + 16);
    py_json_dumps(&coerced_val, &mut out);
    Ok(out)
}
