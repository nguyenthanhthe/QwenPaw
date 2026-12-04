//! The Rust port of `src/qwenpaw/utils/markdown_cjk.py`.

#![forbid(unsafe_code)]

use unicode_general_category::{GeneralCategory, get_general_category};

const CJK_RANGES: &[(u32, u32)] = &[
    (0x2E80, 0x2EFF),
    (0x3005, 0x3005),
    (0x3007, 0x3007),
    (0x3021, 0x3029),
    (0x3038, 0x303B),
    (0x3041, 0x3096),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FD, 0x30FF),
    (0x31F0, 0x31FF),
    (0xFF66, 0xFF9D),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
    (0x1100, 0x11FF),
    (0x3130, 0x318F),
    (0xA960, 0xA97F),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7FF),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2EBEF),
    (0x2F800, 0x2FA1F),
];

fn is_core_punctuation(ch: char) -> bool {
    matches!(ch, '。' | '！' | '？' | '；' | '：' | '，' | '、' | '…')
}

fn is_trailing_closer(ch: char) -> bool {
    matches!(
        ch,
        '”' | '’' | '」' | '』' | '】' | '》' | '〉' | '）' | '〕' | '］'
    )
}

fn is_cjk(ch: char) -> bool {
    let point = ch as u32;
    CJK_RANGES
        .iter()
        .any(|&(start, end)| (start..=end).contains(&point))
}

fn is_py_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}')
}

fn is_punctuation_or_symbol(ch: char) -> bool {
    matches!(
        get_general_category(ch),
        GeneralCategory::ConnectorPunctuation
            | GeneralCategory::DashPunctuation
            | GeneralCategory::OpenPunctuation
            | GeneralCategory::ClosePunctuation
            | GeneralCategory::InitialPunctuation
            | GeneralCategory::FinalPunctuation
            | GeneralCategory::OtherPunctuation
            | GeneralCategory::MathSymbol
            | GeneralCategory::CurrencySymbol
            | GeneralCategory::ModifierSymbol
            | GeneralCategory::OtherSymbol
    )
}

fn leading_spaces_up_to_3(line: &[char]) -> usize {
    line.iter().take(3).take_while(|&&c| c == ' ').count()
}

fn is_blank(line: &[char]) -> bool {
    line.iter().all(|&c| c == ' ' || c == '\t')
}

fn is_indented(line: &[char]) -> bool {
    line.starts_with(&[' ', ' ', ' ', ' ']) || line.first() == Some(&'\t')
}

fn get_opening_fence(line: &[char]) -> Option<(char, usize)> {
    let lead = leading_spaces_up_to_3(line);
    let &ch = line.get(lead)?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let run_len = line[lead..].iter().take_while(|&&c| c == ch).count();
    if run_len < 3 {
        return None;
    }
    let rest = &line[lead + run_len..];
    if ch == '`' && rest.contains(&'`') {
        return None;
    }
    Some((ch, run_len))
}

fn is_closing_fence(line: &[char], fence: (char, usize)) -> bool {
    let offset = leading_spaces_up_to_3(line);
    let run = line[offset..].iter().take_while(|&&c| c == fence.0).count();
    run >= fence.1 && is_blank(&line[offset + run..])
}

fn count_character_run(chars: &[char], start: usize, target: char) -> usize {
    chars[start..].iter().take_while(|&&c| c == target).count()
}

fn count_run(chars: &[char], protected: &[bool], start: usize, target: char) -> usize {
    let mut end = start;
    while end < chars.len() && !protected[end] && chars[end] == target {
        end += 1;
    }
    end - start
}

fn is_escaped(chars: &[char], index: usize) -> bool {
    let mut backslashes = 0usize;
    let mut cursor = index;
    while cursor > 0 && chars[cursor - 1] == '\\' {
        backslashes += 1;
        cursor -= 1;
    }
    backslashes % 2 == 1
}

fn mark_inline_code(chars: &[char], block: &[bool], protected: &mut [bool]) {
    let length = chars.len();
    let mut index = 0;
    while index < length {
        if block[index] || chars[index] != '`' || is_escaped(chars, index) {
            index += 1;
            continue;
        }
        let opening_length = count_character_run(chars, index, '`');
        let mut closing_start = None;
        let mut cursor = index + opening_length;
        while cursor < length {
            if block[cursor] {
                break;
            }
            if chars[cursor] != '`' || is_escaped(chars, cursor) {
                cursor += 1;
                continue;
            }
            let closing_length = count_character_run(chars, cursor, '`');
            if closing_length == opening_length {
                closing_start = Some(cursor);
                break;
            }
            cursor += closing_length;
        }
        match closing_start {
            None => {
                protected[index..].fill(true);
                return;
            }
            Some(close) => {
                let end = close + opening_length;
                protected[index..end].fill(true);
                index = end;
            }
        }
    }
}

fn build_protection_masks(chars: &[char]) -> (Vec<bool>, Vec<bool>, Vec<bool>) {
    let length = chars.len();
    let mut block = vec![false; length];
    let mut paragraph_reset = vec![false; length + 1];
    let mut fence: Option<(char, usize)> = None;

    let mut line_start = 0;
    while line_start < length {
        let newline = chars[line_start..]
            .iter()
            .position(|&c| c == '\n')
            .map(|offset| line_start + offset);
        let line_end_with_newline = newline.map_or(length, |nl| nl + 1);
        let mut content_end = newline.unwrap_or(length);
        if content_end > line_start && chars[content_end - 1] == '\r' {
            content_end -= 1;
        }
        let line = &chars[line_start..content_end];

        if let Some(active_fence) = fence {
            block[line_start..line_end_with_newline].fill(true);
            if is_closing_fence(line, active_fence) {
                fence = None;
            }
        } else if let Some(opening_fence) = get_opening_fence(line) {
            fence = Some(opening_fence);
            block[line_start..line_end_with_newline].fill(true);
        } else if is_indented(line) {
            block[line_start..line_end_with_newline].fill(true);
        } else if is_blank(line) {
            paragraph_reset[line_start] = true;
            paragraph_reset[line_end_with_newline] = true;
        }
        line_start = line_end_with_newline;
    }

    let mut protected = block.clone();
    mark_inline_code(chars, &block, &mut protected);
    (block, protected, paragraph_reset)
}

fn find_trailing_punctuation_start(chars: &[char], end: usize) -> Option<usize> {
    let mut cursor = end;
    while cursor > 0 && is_trailing_closer(chars[cursor - 1]) {
        cursor -= 1;
    }
    let before_core = cursor;
    while cursor > 0 && is_core_punctuation(chars[cursor - 1]) {
        cursor -= 1;
    }
    (cursor < before_core).then_some(cursor)
}

fn delimiter_flanking(chars: &[char], start: usize, run_length: usize) -> (bool, bool) {
    let previous = start.checked_sub(1).and_then(|i| chars.get(i)).copied();
    let following = chars.get(start + run_length).copied();

    let previous_whitespace = previous.is_none_or(is_py_space);
    let next_whitespace = following.is_none_or(is_py_space);
    let previous_punctuation = previous.is_some_and(is_punctuation_or_symbol);
    let next_punctuation = following.is_some_and(is_punctuation_or_symbol);

    let left_flanking =
        (!next_whitespace) && ((!next_punctuation) || previous_whitespace || previous_punctuation);
    let right_flanking =
        (!previous_whitespace) && ((!previous_punctuation) || next_whitespace || next_punctuation);

    if chars[start] == '*' {
        (left_flanking, right_flanking)
    } else {
        (
            left_flanking && ((!right_flanking) || previous_punctuation),
            right_flanking && ((!left_flanking) || next_punctuation),
        )
    }
}

/// Port of `normalize_cjk_emphasis` (`src/qwenpaw/utils/markdown_cjk.py:98`).
pub fn normalize_cjk_emphasis(text: String) -> Result<String, String> {
    if text.is_empty() || (!text.contains('*') && !text.contains('_')) {
        return Ok(text);
    }

    let mut chars = Vec::new();
    let mut byte_offsets = Vec::new();
    for (byte_idx, ch) in text.char_indices() {
        byte_offsets.push(byte_idx);
        chars.push(ch);
    }
    byte_offsets.push(text.len());

    let (block, protected, paragraph_reset) = build_protection_masks(&chars);
    let mut replacements: Vec<(usize, usize, usize)> = Vec::new();
    let mut delimiters: Vec<(char, usize)> = Vec::new();
    let mut was_block = false;

    let length = chars.len();
    let mut index = 0;
    while index < length {
        if paragraph_reset[index] {
            delimiters.clear();
        }
        if block[index] {
            if !was_block {
                delimiters.clear();
            }
            was_block = true;
            index += 1;
            continue;
        }
        if was_block {
            delimiters.clear();
            was_block = false;
        }
        if protected[index] {
            index += 1;
            continue;
        }

        let character = chars[index];
        if character != '*' && character != '_' {
            index += 1;
            continue;
        }

        let run_length = count_run(&chars, &protected, index, character);
        if !matches!(run_length, 1..=3) || is_escaped(&chars, index) {
            index += run_length;
            continue;
        }

        let matching_top = delimiters.last() == Some(&(character, run_length));
        if matching_top
            && let Some(punct_start) = find_trailing_punctuation_start(&chars, index)
            && chars.get(index + run_length).copied().is_some_and(is_cjk)
            && !protected[punct_start..index + run_length]
                .iter()
                .any(|&p| p)
        {
            delimiters.pop();
            replacements.push((punct_start, index, index + run_length));
            index += run_length;
            continue;
        }

        let (can_open, can_close) = delimiter_flanking(&chars, index, run_length);
        if can_close && matching_top {
            delimiters.pop();
        } else if can_open {
            delimiters.push((character, run_length));
        }
        index += run_length;
    }

    if replacements.is_empty() {
        return Ok(text);
    }

    let mut output = String::with_capacity(text.len());
    let mut copied_through = 0usize;
    for (punct_start, delim_start, delim_end) in replacements {
        output.push_str(&text[byte_offsets[copied_through]..byte_offsets[punct_start]]);
        output.push_str(&text[byte_offsets[delim_start]..byte_offsets[delim_end]]);
        output.push_str(&text[byte_offsets[punct_start]..byte_offsets[delim_start]]);
        copied_through = delim_end;
    }
    output.push_str(&text[byte_offsets[copied_through]..]);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repairs_cjk_emphasis_and_preserves_code() {
        assert_eq!(
            normalize_cjk_emphasis("**粗体。**后文".into()),
            Ok("**粗体**。后文".into())
        );
        assert_eq!(
            normalize_cjk_emphasis("**内容！？…”）**后".into()),
            Ok("**内容**！？…”）后".into())
        );
        assert_eq!(
            normalize_cjk_emphasis("```\n**代码。**后\n```".into()),
            Ok("```\n**代码。**后\n```".into())
        );
    }
}
