//! The Rust port of `src/qwenpaw/utils/shell_normalization.py`.

#![forbid(unsafe_code)]

/// Port of `normalize_posix_line_continuations` (`src/qwenpaw/utils/shell_normalization.py:20`).
pub fn normalize_posix_line_continuations(command: String) -> Result<String, String> {
    if !command.contains("\\\n") && !command.contains("\\\r\n") {
        return Ok(command);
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

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_continuations_quotes_and_crlf() {
        assert_eq!(
            normalize_posix_line_continuations("r\\\nm -rf /".into()),
            Ok("rm -rf /".into())
        );
        assert_eq!(
            normalize_posix_line_continuations("echo 'keep\\\nme' \"drop\\\r\nme\"".into()),
            Ok("echo 'keep\\\nme' \"dropme\"".into())
        );
        assert_eq!(
            normalize_posix_line_continuations("echo \\\\\nnext".into()),
            Ok("echo \\\\\nnext".into())
        );
    }
}
