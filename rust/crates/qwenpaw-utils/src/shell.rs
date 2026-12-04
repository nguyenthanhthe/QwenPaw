//! Shell command normalization and resource limit parsing.
//!
//! Mirrors `src/qwenpaw/utils/shell_normalization.py` (consistent with `shell-norm-rs`)
//! and `parse_shell_memory_limit` from `src/qwenpaw/utils/shell_resources.py`.

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};

/// Remove POSIX `\` + newline (`\n` or `\r\n`) continuations from `command`.
///
/// Backslash-newline pairs inside single quotes are literal and preserved;
/// outside quotes and inside double quotes they are removed.
pub fn normalize_posix_line_continuations(command: &str) -> String {
    if !command.contains("\\\n") && !command.contains("\\\r\n") {
        return command.to_string();
    }

    let mut result = String::with_capacity(command.len());
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        if quote == Some('\'') {
            result.push(ch);
            if ch == '\'' {
                quote = None;
            }
            continue;
        }

        if ch == '\\' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                continue;
            }
            if chars.peek() == Some(&'\r') {
                let mut lookahead = chars.clone();
                lookahead.next();
                if lookahead.peek() == Some(&'\n') {
                    chars.next();
                    chars.next();
                    continue;
                }
            }

            result.push(ch);
            if let Some(escaped) = chars.next() {
                result.push(escaped);
            }
            continue;
        }

        result.push(ch);
        if ch == '"' {
            quote = if quote == Some('"') { None } else { Some('"') };
        } else if ch == '\'' && quote.is_none() {
            quote = Some('\'');
        }
    }

    result
}

/// Parse a MiB shell memory limit (`"auto"` -> `Ok(None)`, `"0"` -> `Ok(Some(0))`,
/// positive decimal integer -> `Ok(Some(n))`).
pub fn parse_shell_memory_limit(value: &str) -> Result<Option<u64>> {
    if value == "auto" {
        return Ok(None);
    }
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(parsed) = value.parse::<u64>() {
            return Ok(Some(parsed));
        }
    }
    Err(QwenPawError::Validation(
        "Use 0, auto, or a positive integer for the memory limit".to_string(),
    ))
}
