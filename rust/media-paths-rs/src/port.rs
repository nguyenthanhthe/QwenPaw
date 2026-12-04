//! The Rust port of `src/qwenpaw/utils/media_paths.py`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use unicode_general_category::{GeneralCategory as GC, get_general_category};

const REMOTE_SCHEMES: &[&str] = &["data", "ftp", "gs", "http", "https", "oss", "s3"];

fn is_py_alpha(c: char) -> bool {
    matches!(
        get_general_category(c),
        GC::UppercaseLetter
            | GC::LowercaseLetter
            | GC::TitlecaseLetter
            | GC::ModifierLetter
            | GC::OtherLetter
    )
}

fn is_windows_drive(path: &str) -> bool {
    let mut chars = path.chars();
    chars.next().is_some_and(is_py_alpha) && chars.next() == Some(':')
}

fn percent_unquote(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let (mut out, mut raw, mut i) = (String::with_capacity(input.len()), Vec::new(), 0);
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            raw.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        if !raw.is_empty() {
            out.push_str(&String::from_utf8_lossy(&raw));
            raw.clear();
        }
        let next = bytes[i..]
            .iter()
            .position(|&b| b == b'%')
            .map_or(bytes.len(), |p| i + p);
        let end = if next == i { i + 1 } else { next };
        out.push_str(&input[i..end]);
        i = end;
    }
    if !raw.is_empty() {
        out.push_str(&String::from_utf8_lossy(&raw));
    }
    out
}

fn check_bracketed_host(host: &str) -> Result<(), String> {
    if let Some(rest) = host.strip_prefix('v') {
        let valid = rest.split_once('.').is_some_and(|(v, b)| {
            !v.is_empty() && v.bytes().all(|x| x.is_ascii_hexdigit()) && !b.is_empty()
        });
        return valid
            .then_some(())
            .ok_or_else(|| "ValueError: IPvFuture address is invalid".into());
    }
    let addr = match host.split_once('%') {
        Some((a, s)) if !s.is_empty() && !s.contains('%') => a,
        Some(_) => return Err("ValueError: Invalid IPv6 URL".into()),
        None => host,
    };
    if Ipv6Addr::from_str(addr).is_ok() {
        Ok(())
    } else if Ipv4Addr::from_str(host).is_ok() {
        Err("ValueError: An IPv4 address cannot be in brackets".into())
    } else {
        Err("ValueError: Invalid IPv6 URL".into())
    }
}

fn urlparse_scheme(raw: &str) -> Result<String, String> {
    let t = raw.trim_start_matches(|c| c <= ' ');
    let clean: Cow<'_, str> = if t.contains(['\t', '\r', '\n']) {
        Cow::Owned(
            t.chars()
                .filter(|&c| !matches!(c, '\t' | '\r' | '\n'))
                .collect(),
        )
    } else {
        Cow::Borrowed(t)
    };
    let (mut url, mut scheme) = (clean.as_ref(), String::new());
    if let Some(c) = url.find(':')
        && c > 0
        && url.as_bytes()[0].is_ascii_alphabetic()
        && url.as_bytes()[..c]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        scheme = url[..c].to_ascii_lowercase();
        url = &url[c + 1..];
    }
    if let Some(after) = url.strip_prefix("//") {
        let netloc = &after[..after.find(['/', '?', '#']).unwrap_or(after.len())];
        let (o, cl) = (netloc.contains('['), netloc.contains(']'));
        if o != cl {
            return Err("ValueError: Invalid IPv6 URL".into());
        }
        if o {
            let hp = netloc.rsplit_once('@').map_or(netloc, |(_, r)| r);
            let h = if let Some((pre, rest)) = hp.split_once('[') {
                let (h, p) = rest
                    .split_once(']')
                    .ok_or_else(|| "ValueError: Invalid IPv6 URL".to_string())?;
                if !pre.is_empty() || (!p.is_empty() && !p.starts_with(':')) {
                    return Err("ValueError: Invalid IPv6 URL".into());
                }
                h
            } else {
                hp.split_once(':').map_or(hp, |(h, _)| h)
            };
            check_bracketed_host(h)?;
        }
    }
    Ok(scheme)
}

fn nt_basename(path: &str) -> &str {
    let b = path.as_bytes();
    let sep = |x: u8| x == b'\\' || x == b'/';
    let tail = if b.first().copied().is_some_and(sep) {
        if b.get(1).copied().is_some_and(sep) {
            let unc = b.len() >= 8
                && b[2] == b'?'
                && sep(b[3])
                && b[4..7].eq_ignore_ascii_case(b"UNC")
                && sep(b[7]);
            let s = if unc { 8 } else { 2 };
            let Some(i1) = b[s..].iter().position(|&c| sep(c)).map(|p| s + p) else {
                return "";
            };
            let Some(i2) = b[i1 + 1..].iter().position(|&c| sep(c)).map(|p| i1 + 1 + p) else {
                return "";
            };
            &path[i2 + 1..]
        } else {
            &path[1..]
        }
    } else if let Some(c0) = path.chars().next()
        && let Some(rest) = path[c0.len_utf8()..].strip_prefix(':')
    {
        rest.strip_prefix(['\\', '/']).unwrap_or(rest)
    } else {
        path
    };
    tail.rsplit_once(['\\', '/']).map_or(tail, |(_, n)| n)
}

/// Port of `file_url_to_path` (`src/qwenpaw/utils/media_paths.py:17`).
pub fn file_url_to_path(url: String) -> Result<String, String> {
    let Some(mut val) = url.strip_prefix("file://") else {
        return Ok(percent_unquote(&url));
    };
    if val.starts_with("localhost/") {
        val = &val[9..];
    }
    let mut it = val.chars();
    let (c0, c1, c2) = (it.next(), it.next(), it.next());
    if c0 == Some('/') && c1.is_some_and(is_py_alpha) && c2 == Some(':') {
        val = &val[1..];
    } else if !(c0.is_some_and(is_py_alpha) && c1 == Some(':') || val.starts_with("\\\\"))
        && !val.starts_with('/')
    {
        return Ok(percent_unquote(&format!("//{val}")));
    }
    Ok(percent_unquote(val))
}

/// Port of `local_media_path` (`src/qwenpaw/utils/media_paths.py:40`).
pub fn local_media_path(url: String) -> Result<Option<String>, String> {
    let path = file_url_to_path(url)?;
    let scheme = urlparse_scheme(&path)?;
    if REMOTE_SCHEMES.contains(&scheme.as_str()) || (!scheme.is_empty() && !is_windows_drive(&path))
    {
        return Ok(None);
    }
    Ok((!path.is_empty()).then_some(path))
}

/// Port of `media_basename` (`src/qwenpaw/utils/media_paths.py:52`).
pub fn media_basename(path: String) -> Result<String, String> {
    let path = if path.starts_with("file://") {
        file_url_to_path(path)?
    } else {
        path
    };
    let win = is_windows_drive(&path)
        || path.starts_with("\\\\")
        || path.starts_with("//")
        || path.starts_with(".\\")
        || path.starts_with("..\\")
        || (cfg!(windows) && !path.starts_with('/') && urlparse_scheme(&path)?.is_empty());
    let name = if win {
        nt_basename(&path)
    } else {
        path.rsplit_once('/').map_or(path.as_str(), |(_, t)| t)
    };
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_urls_and_extracts_basenames() {
        assert_eq!(
            file_url_to_path("file:///C:/a%20b.png".into()),
            Ok("C:/a b.png".into())
        );
        assert_eq!(
            local_media_path("https://example.com/a.png".into()),
            Ok(None)
        );
        assert_eq!(
            media_basename("/tmp/a\\b.png".into()),
            Ok("a\\b.png".into())
        );
        assert_eq!(
            media_basename("\\\\srv\\sh\\b.png".into()),
            Ok("b.png".into())
        );
        assert_eq!(media_basename("\\\\srv\\sh".into()), Ok(String::new()));
    }
}
