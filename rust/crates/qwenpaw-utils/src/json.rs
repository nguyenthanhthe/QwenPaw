//! JSON corruption recovery, LLM JSON repair, and atomic file writes.
//!
//! Mirrors `src/qwenpaw/utils/json_utils.py` (verified by `json-utils-rs`) and
//! atomic write helpers from `src/qwenpaw/utils/io_utils.py`.

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};
use serde::Serialize;
use serde_json::{Deserializer, Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

/// Parse JSON with corruption recovery, returning a JSON object map or empty map.
///
/// Attempts standard parsing first; if trailing garbage is present, recovers the
/// first valid JSON object via streaming `Deserializer::from_str`. Non-object
/// roots or completely unparseable input return an empty map.
pub fn safe_json_loads(content: &str, _filepath: &str) -> Map<String, Value> {
    if let Ok(value) = serde_json::from_str::<Value>(content) {
        return match value {
            Value::Object(map) => map,
            _ => Map::new(),
        };
    }

    let trimmed = content.trim_start_matches([' ', '\t', '\n', '\r']);
    if !trimmed.starts_with('{') {
        return Map::new();
    }

    let mut stream = Deserializer::from_str(trimmed).into_iter::<Value>();
    if let Some(Ok(Value::Object(map))) = stream.next() {
        return map;
    }

    Map::new()
}

/// Strip surrounding Markdown code fences (e.g. ```` ```json ... ``` ````) if present.
fn strip_code_fences(input: &str) -> &str {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        // Drop optional info string on the opening fence line.
        let body = match rest.find('\n') {
            Some(nl) => &rest[nl + 1..],
            None => return trimmed,
        };
        if let Some(end) = body.rfind("```") {
            return body[..end].trim();
        }
        return body.trim();
    }
    trimmed
}

/// Remove trailing commas before `}` or `]` outside JSON string literals.
fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();

        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch_len;
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += ch_len;
            continue;
        }

        if ch == ',' {
            let mut look = i + ch_len;
            while look < bytes.len() && matches!(bytes[look], b' ' | b'\t' | b'\n' | b'\r') {
                look += 1;
            }
            if look < bytes.len() && matches!(bytes[look], b'}' | b']') {
                i += ch_len;
                continue;
            }
        }

        out.push(ch);
        i += ch_len;
    }
    out
}

/// Close any unterminated string literal and open `{`/`[` delimiters on truncated JSON.
fn balance_truncated_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut stack: Vec<char> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;

    for ch in input.chars() {
        out.push(ch);
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' if stack.last() == Some(&ch) => {
                stack.pop();
            }
            _ => {}
        }
    }

    if in_string {
        if escaped {
            out.pop();
        }
        out.push('"');
    }

    let cleaned = strip_trailing_commas(&out);
    let mut final_out = cleaned.trim_end().to_string();
    while final_out.ends_with(',') || final_out.ends_with(':') {
        if final_out.ends_with(':') {
            final_out.push_str("null");
            break;
        }
        final_out.pop();
        final_out = final_out.trim_end().to_string();
    }
    while let Some(close) = stack.pop() {
        final_out.push(close);
    }
    final_out
}

/// Best-effort JSON repair for noisy or truncated LLM JSON payloads.
///
/// Handles:
/// 1. Valid JSON (fast path)
/// 2. Markdown code-fence wrappers (```` ```json ... ``` ````)
/// 3. Trailing garbage after the first valid JSON value
/// 4. Trailing commas before `}` / `]`
/// 5. Truncated strings / arrays / objects
pub fn repair_json(content: &str) -> Result<Value> {
    if let Ok(val) = serde_json::from_str::<Value>(content) {
        return Ok(val);
    }

    let unfenced = strip_code_fences(content);
    if let Ok(val) = serde_json::from_str::<Value>(unfenced) {
        return Ok(val);
    }

    // Try streaming first value from leading `{` or `[`.
    if let Some(start) = unfenced.find(['{', '[']) {
        let slice = &unfenced[start..];
        let mut stream = Deserializer::from_str(slice).into_iter::<Value>();
        if let Some(Ok(val)) = stream.next() {
            return Ok(val);
        }

        let no_trailing = strip_trailing_commas(slice);
        if let Ok(val) = serde_json::from_str::<Value>(&no_trailing) {
            return Ok(val);
        }
        let mut stream2 = Deserializer::from_str(&no_trailing).into_iter::<Value>();
        if let Some(Ok(val)) = stream2.next() {
            return Ok(val);
        }

        let balanced = balance_truncated_json(&no_trailing);
        if let Ok(val) = serde_json::from_str::<Value>(&balanced) {
            return Ok(val);
        }
    }

    let no_trailing = strip_trailing_commas(unfenced);
    serde_json::from_str::<Value>(&no_trailing).map_err(QwenPawError::Json)
}

/// Atomically write raw bytes to `path` via a sibling temporary file and rename.
///
/// On Unix, applies `mode` (e.g. `Some(0o600)`) to the temp file before rename.
pub fn write_bytes_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    let tmp_name = format!(".{file_name}.{}.tmp", Uuid::new_v4().simple());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Some(m) = mode {
                opts.mode(m);
            }
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }

    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m));
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }
    Ok(())
}

/// Atomically serialize `value` as pretty-printed UTF-8 JSON to `path`.
pub fn write_json_atomic<T: Serialize + ?Sized>(
    path: &Path,
    value: &T,
    mode: Option<u32>,
) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_bytes_atomic(path, &bytes, mode)
}
