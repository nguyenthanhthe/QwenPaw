//! Safe rule-generalization validation helpers.
//!
//! Mirrors `src/qwenpaw/governance/generalize.py`.

#![forbid(unsafe_code)]

use crate::governance::policy::{fnmatch, glob_match, parse_match};

/// Shell commands whose effect is destructive or privilege-escalating and
/// must NEVER be widened into wildcard rules (e.g. `rm *`, `sudo *`).
pub const NO_GENERALIZE_COMMANDS: &[&str] = &[
    "rm", "rmdir", "dd", "mkfs", "sudo", "chmod", "chown", "chgrp", "kill", "killall", "pkill",
    "reboot", "shutdown", "halt", "poweroff", "shred",
];

/// Return a literal `"ToolName(target)"` rule match expression.
pub fn exact_match(tool_name: &str, target: &str) -> String {
    format!("{tool_name}({target})")
}

/// Normalize raw model output into a single glob pattern, unwrapping optional
/// `ToolName(...)` wrappers and stripping quotes.
pub fn extract_pattern(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut line = trimmed.lines().next().unwrap_or("").trim().to_string();
    if line.contains('(') && line.ends_with(')') {
        if let Ok((_, inner)) = parse_match(&line) {
            line = inner.to_string();
        }
    }
    line.trim()
        .trim_matches(|c| {
            matches!(
                c,
                '"' | '\'' | '`' | '\u{201c}' | '\u{201d}' | '\u{2018}' | '\u{2019}'
            )
        })
        .to_string()
}

/// Validate a proposed generalized glob `pattern` against `target` and `tool_type`.
///
/// Enforces all three safety guards from `generalize.py::_is_safe_generalization`:
/// 1. Well-formed and not a bare wildcard (`*`, `**`, `*/*`).
/// 2. Still matches the originally approved `target`.
/// 3. Preserves the anchor (leading command token for `shell`, refusing
///    [`NO_GENERALIZE_COMMANDS`]; parent directory segment boundary for `file`).
pub fn is_safe_generalization(target: &str, pattern: &str, tool_type: &str) -> bool {
    let p = pattern.trim().trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '`' | '\u{201c}' | '\u{201d}' | '\u{2018}' | '\u{2019}'
        )
    });
    if p.is_empty()
        || p.trim_matches(|c| matches!(c, '*' | '?' | '/' | ' '))
            .is_empty()
    {
        return false;
    }

    let matches_orig = if tool_type == "file" {
        glob_match(p, target)
    } else {
        fnmatch(target, p)
    };
    if !matches_orig {
        return false;
    }

    if tool_type == "shell" {
        let Some(head) = target.split_whitespace().next() else {
            return false;
        };
        if !p.starts_with(head) {
            return false;
        }
        if NO_GENERALIZE_COMMANDS.contains(&head) {
            return false;
        }
    } else if tool_type == "file" {
        if let Some((parent, _)) = target.rsplit_once('/') {
            if !parent.is_empty() && !(p == parent || p.starts_with(&format!("{parent}/"))) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generalization_guards_enforce_anchors_and_block_destructive_widening() {
        assert!(is_safe_generalization("git status", "git *", "shell"));
        assert!(!is_safe_generalization("git status", "*", "shell"));
        assert!(!is_safe_generalization("rm foo.txt", "rm *", "shell"));
        assert!(!is_safe_generalization("sudo ls", "sudo *", "shell"));

        assert!(is_safe_generalization("/ws/src/a.rs", "/ws/src/**", "file"));
        assert!(!is_safe_generalization("/ws/src/a.rs", "/ws/**", "file"));
        assert!(!is_safe_generalization(
            "/ws/src/a.rs",
            "/ws/src*/**",
            "file"
        ));

        assert_eq!(extract_pattern("Bash(git *)\n"), "git *");
    }
}
