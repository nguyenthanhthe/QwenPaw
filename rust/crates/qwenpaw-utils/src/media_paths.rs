//! Pure path parsing helpers for media URL sources.
//!
//! Mirrors `src/qwenpaw/utils/media_paths.py` (consistent with `media-paths-rs`).

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use unicode_general_category::{get_general_category, GeneralCategory};

fn is_py_alpha(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
    )
}

fn is_windows_drive(path: &str) -> bool {
    let mut chars = path.chars();
    chars.next().is_some_and(is_py_alpha) && chars.next() == Some(':')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_unquote(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut raw: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                raw.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if !raw.is_empty() {
            out.push_str(&String::from_utf8_lossy(&raw));
            raw.clear();
        }
        let next_pct = bytes[i..]
            .iter()
            .position(|&b| b == b'%')
            .map_or(bytes.len(), |p| i + p);
        let chunk_end = if next_pct == i { i + 1 } else { next_pct };
        out.push_str(&input[i..chunk_end]);
        i = chunk_end;
    }
    if !raw.is_empty() {
        out.push_str(&String::from_utf8_lossy(&raw));
    }
    out
}

fn check_bracketed_host(host: &str) -> Result<()> {
    if let Some(rest) = host.strip_prefix('v') {
        if let Some((ver, body)) = rest.split_once('.') {
            if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_hexdigit()) && !body.is_empty() {
                return Ok(());
            }
        }
        return Err(QwenPawError::Validation(
            "IPvFuture address is invalid".to_string(),
        ));
    }
    let addr = match host.split_once('%') {
        Some((a, scope)) if !scope.is_empty() && !scope.contains('%') => a,
        Some(_) => return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string())),
        None => host,
    };
    if Ipv6Addr::from_str(addr).is_ok() {
        return Ok(());
    }
    if Ipv4Addr::from_str(host).is_ok() {
        return Err(QwenPawError::Validation(
            "An IPv4 address cannot be in brackets".to_string(),
        ));
    }
    Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()))
}

fn urlparse_scheme(raw: &str) -> Result<String> {
    let trimmed = raw.trim_start_matches(|c| c <= ' ');
    let cleaned: Cow<'_, str> = if trimmed.contains(['\t', '\r', '\n']) {
        Cow::Owned(
            trimmed
                .chars()
                .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
                .collect(),
        )
    } else {
        Cow::Borrowed(trimmed)
    };
    let mut url = cleaned.as_ref();
    let mut scheme = String::new();
    if let Some(colon) = url.find(':') {
        if colon > 0
            && url.as_bytes()[0].is_ascii_alphabetic()
            && url.as_bytes()[..colon]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            scheme = url[..colon].to_ascii_lowercase();
            url = &url[colon + 1..];
        }
    }
    if let Some(after) = url.strip_prefix("//") {
        let netloc = &after[..after.find(['/', '?', '#']).unwrap_or(after.len())];
        let (has_open, has_close) = (netloc.contains('['), netloc.contains(']'));
        if has_open != has_close {
            return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
        }
        if has_open {
            let hp = netloc.rsplit_once('@').map_or(netloc, |(_, r)| r);
            if let Some((before, rest)) = hp.split_once('[') {
                if !before.is_empty() {
                    return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
                }
                let Some((h, port)) = rest.split_once(']') else {
                    return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
                };
                if !port.is_empty() && !port.starts_with(':') {
                    return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
                }
                check_bracketed_host(h)?;
            } else {
                check_bracketed_host(hp.split_once(':').map_or(hp, |(h, _)| h))?;
            }
        }
    }
    Ok(scheme)
}

fn nt_basename(path: &str) -> &str {
    let b = path.as_bytes();
    let is_sep = |x: u8| x == b'\\' || x == b'/';
    let tail = if b.first().copied().is_some_and(is_sep) {
        if b.get(1).copied().is_some_and(is_sep) {
            let unc = b.len() >= 8
                && b[2] == b'?'
                && is_sep(b[3])
                && b[4..7].eq_ignore_ascii_case(b"UNC")
                && is_sep(b[7]);
            let start = if unc { 8 } else { 2 };
            let Some(i1) = b[start..]
                .iter()
                .position(|&c| is_sep(c))
                .map(|p| start + p)
            else {
                return "";
            };
            let Some(i2) = b[i1 + 1..]
                .iter()
                .position(|&c| is_sep(c))
                .map(|p| i1 + 1 + p)
            else {
                return "";
            };
            &path[i2 + 1..]
        } else {
            &path[1..]
        }
    } else if let Some(first) = path.chars().next() {
        if let Some(after_colon) = path[first.len_utf8()..].strip_prefix(':') {
            after_colon.strip_prefix(['\\', '/']).unwrap_or(after_colon)
        } else {
            path
        }
    } else {
        path
    };
    tail.rsplit_once(['\\', '/']).map_or(tail, |(_, name)| name)
}

/// Convert a `file://` URI (or percent-encoded path) to a cross-platform local path string.
pub fn file_url_to_path(url: &str) -> String {
    let Some(mut value) = url.strip_prefix("file://") else {
        return percent_unquote(url);
    };
    if let Some(after_local) = value.strip_prefix("localhost/") {
        value = &value[value.len() - after_local.len() - 1..];
    }
    let mut chars = value.chars();
    let (c0, c1, c2) = (chars.next(), chars.next(), chars.next());
    if c0 == Some('/') && c1.is_some_and(is_py_alpha) && c2 == Some(':') {
        value = &value[1..];
    } else if (c0.is_some_and(is_py_alpha) && c1 == Some(':')) || value.starts_with("\\\\") {
        // Keep Windows drive or UNC prefix as-is.
    } else if !value.starts_with('/') {
        return percent_unquote(&format!("//{value}"));
    }
    percent_unquote(value)
}

/// Return a local media path, or `Ok(None)` for a remote URL or empty input.
pub fn local_media_path(url: &str) -> Result<Option<String>> {
    let path = file_url_to_path(url);
    let scheme = urlparse_scheme(&path)?;
    if matches!(
        scheme.as_str(),
        "data" | "ftp" | "gs" | "http" | "https" | "oss" | "s3"
    ) {
        return Ok(None);
    }
    if !scheme.is_empty() && !is_windows_drive(&path) {
        return Ok(None);
    }
    Ok((!path.is_empty()).then_some(path))
}

/// Extract a media filename without treating POSIX backslashes as separators.
pub fn media_basename(path: &str) -> Result<String> {
    let owned;
    let effective = if path.starts_with("file://") {
        owned = file_url_to_path(path);
        owned.as_str()
    } else {
        path
    };
    let windows_path = is_windows_drive(effective)
        || effective.starts_with("\\\\")
        || effective.starts_with("//")
        || effective.starts_with(".\\")
        || effective.starts_with("..\\")
        || (cfg!(windows) && !effective.starts_with('/') && urlparse_scheme(effective)?.is_empty());
    let name = if windows_path {
        nt_basename(effective)
    } else {
        effective
            .rsplit_once('/')
            .map_or(effective, |(_, tail)| tail)
    };
    Ok(name.to_string())
}
