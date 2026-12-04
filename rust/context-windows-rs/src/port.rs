//! The Rust port of `src/qwenpaw/providers/context_windows.py`.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

/// Fallback input-context window when nothing else resolves (128k).
pub const DEFAULT_CONTEXT_WINDOW: i64 = 128 * 1024;

/// Static catalog of `(pattern, max_input_tokens)` in original source order.
const KNOWN_CONTEXT_WINDOWS: &[(&str, i64)] = &[
    // --- Qwen / DashScope ---
    ("qwen-long", 10_000_000),
    ("qwen-flash", 1_000_000),
    ("qwen-turbo-latest", 1_000_000),
    ("qwen-turbo", 131_072),
    ("qwen3.8", 1_000_000),
    ("qwen3.7-max", 1_000_000),
    ("qwen3.7-plus", 1_000_000),
    ("qwen3.6-plus", 1_000_000),
    ("qwen-plus-latest", 1_000_000),
    ("qwen-plus", 131_072),
    ("qwen3-coder-plus", 1_000_000),
    ("qwen3-coder", 262_144),
    ("qwen3-max", 262_144),
    ("qwen-max", 131_072),
    ("qwq", 131_072),
    // --- Anthropic ---
    ("claude-instant", 100_000),
    ("claude-2", 100_000),
    ("claude", 200_000),
    // --- OpenAI ---
    ("gpt-4.1", 1_047_576),
    ("gpt-5", 272_000),
    ("o4-mini", 200_000),
    ("o3", 200_000),
    // --- Google ---
    ("gemini-1.5-pro", 2_097_152),
    ("gemini", 1_048_576),
    // --- MiniMax ---
    ("minimax-m3", 1_000_000),
    ("minimax-m2.7", 204_800),
    // --- Others ---
    ("kimi-k3", 1_000_000),
    ("kimi-k2", 262_144),
    ("glm-5.2", 1_000_000),
    ("glm-4.6", 200_000),
    ("grok-4-fast", 2_000_000),
    ("grok-4", 256_000),
];

fn patterns() -> &'static [(&'static str, i64)] {
    static PATTERNS: OnceLock<Vec<(&'static str, i64)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let mut entries = KNOWN_CONTEXT_WINDOWS.to_vec();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        entries
    })
}

fn matches_at_boundary(model_id: &str, pattern: &str) -> bool {
    let mut offset = 0;
    while let Some(rel) = model_id[offset..].find(pattern) {
        let idx = offset + rel;
        let at_boundary = match model_id[..idx].chars().next_back() {
            None => true,
            Some(prev) => !prev.is_alphanumeric(),
        };
        if at_boundary {
            return true;
        }
        let Some(ch) = model_id[idx..].chars().next() else {
            break;
        };
        offset = idx + ch.len_utf8();
    }
    false
}

/// Port of `known_context_size` (`src/qwenpaw/providers/context_windows.py:111`).
pub fn known_context_size(model_id: String) -> Result<Option<i64>, String> {
    let normalized = model_id.to_lowercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    for &(pattern, tokens) in patterns() {
        if matches_at_boundary(&normalized, pattern) {
            return Ok(Some(tokens));
        }
    }
    Ok(None)
}

/// Port of `resolve_context_window` (`src/qwenpaw/providers/context_windows.py:126`).
pub fn resolve_context_window(
    model_id: String,
    configured: Option<i64>,
    configured_is_explicit: bool,
    use_catalog: bool,
    auto_detected: Option<i64>,
) -> Result<i64, String> {
    if let Some(c) = configured
        && configured_is_explicit
    {
        return Ok(c);
    }
    if let Some(a) = auto_detected
        && a > 0
    {
        return Ok(a);
    }
    if let Some(c) = configured
        && c > 0
        && c != DEFAULT_CONTEXT_WINDOW
    {
        return Ok(c);
    }
    if use_catalog && let Some(known) = known_context_size(model_id)? {
        return Ok(known);
    }
    Ok(DEFAULT_CONTEXT_WINDOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_patterns_and_boundaries() {
        assert_eq!(known_context_size("qwen-long".into()), Ok(Some(10_000_000)));
        assert_eq!(
            known_context_size("anthropic/claude-2".into()),
            Ok(Some(100_000))
        );
        assert_eq!(
            known_context_size("us.anthropic.claude-haiku-4-5".into()),
            Ok(Some(200_000))
        );
        assert_eq!(known_context_size("gpt-4o3x".into()), Ok(None));
        assert_eq!(known_context_size("gpt-4o3-o3".into()), Ok(Some(200_000)));
        assert_eq!(known_context_size(String::new()), Ok(None));
    }

    #[test]
    fn test_resolve_precedence() {
        assert_eq!(
            resolve_context_window(
                "claude-sonnet-4-5".into(),
                Some(DEFAULT_CONTEXT_WINDOW),
                true,
                true,
                Some(1_000_000)
            ),
            Ok(DEFAULT_CONTEXT_WINDOW)
        );
        assert_eq!(
            resolve_context_window(
                "claude-sonnet-4-5".into(),
                Some(64_000),
                false,
                true,
                Some(1_000_000)
            ),
            Ok(1_000_000)
        );
        assert_eq!(
            resolve_context_window("qwen3-coder:30b".into(), None, false, false, None),
            Ok(DEFAULT_CONTEXT_WINDOW)
        );
    }
}
