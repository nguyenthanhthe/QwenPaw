//! The Rust port of `src/qwenpaw/providers/tool_tag_parser.py`.

#![forbid(unsafe_code)]

const THINK_START: &str = "<think>";
const THINK_END: &str = "</think>";
const TOOL_CALL_START: &str = "<tool_call>";

fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn py_trim(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

/// Port of `text_contains_think_tag` (`src/qwenpaw/providers/tool_tag_parser.py:278`).
pub fn text_contains_think_tag(text: String) -> Result<bool, String> {
    Ok(text.contains(THINK_START))
}

/// Port of `extract_thinking_from_text` (`src/qwenpaw/providers/tool_tag_parser.py:283`).
pub fn extract_thinking_from_text(text: String) -> Result<serde_json::Value, String> {
    let (thinking, remaining_text, has_open_tag) = if let Some(start) = text.find(THINK_START) {
        let after_start = start + THINK_START.len();
        if let Some(end_rel) = text[after_start..].find(THINK_END) {
            let thinking = py_trim(&text[after_start..after_start + end_rel]).to_string();
            let after_end = after_start + end_rel + THINK_END.len();
            let mut combined = String::with_capacity(start + (text.len() - after_end));
            combined.push_str(&text[..start]);
            combined.push_str(&text[after_end..]);
            let remaining = py_trim(&combined).to_string();
            (thinking, remaining, false)
        } else {
            let remaining = py_trim(&text[..start]).to_string();
            let thinking = py_trim(&text[after_start..]).to_string();
            (thinking, remaining, true)
        }
    } else {
        (String::new(), text, false)
    };

    Ok(serde_json::json!({
        "$object": "TextWithThinking",
        "attrs": {
            "thinking": thinking,
            "remaining_text": remaining_text,
            "has_open_tag": has_open_tag,
        }
    }))
}

/// Port of `text_contains_tool_call_tag` (`src/qwenpaw/providers/tool_tag_parser.py:315`).
pub fn text_contains_tool_call_tag(text: String) -> Result<bool, String> {
    Ok(text.contains(TOOL_CALL_START))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tag_checks() {
        assert_eq!(text_contains_think_tag("<think>a</think>".into()), Ok(true));
        assert_eq!(text_contains_think_tag("plain".into()), Ok(false));
        assert_eq!(text_contains_tool_call_tag("<tool_call>".into()), Ok(true));
        assert_eq!(text_contains_tool_call_tag("plain".into()), Ok(false));
    }

    #[test]
    fn test_extract_thinking() {
        let res = extract_thinking_from_text("before<think>  reason  </think>after".into());
        assert_eq!(
            res,
            Ok(serde_json::json!({
                "$object": "TextWithThinking",
                "attrs": {
                    "thinking": "reason",
                    "remaining_text": "beforeafter",
                    "has_open_tag": false,
                }
            }))
        );

        let open = extract_thinking_from_text("hi <think> partial ".into());
        assert_eq!(
            open,
            Ok(serde_json::json!({
                "$object": "TextWithThinking",
                "attrs": {
                    "thinking": "partial",
                    "remaining_text": "hi",
                    "has_open_tag": true,
                }
            }))
        );
    }
}
