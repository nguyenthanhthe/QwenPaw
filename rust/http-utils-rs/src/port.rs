//! The Rust port of `src/qwenpaw/utils/http.py`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

fn is_py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn parse_ipv6_with_scope(s: &str) -> Option<Ipv6Addr> {
    let addr = match s.split_once('%') {
        Some((addr, scope)) if !scope.is_empty() && !scope.contains('%') => addr,
        Some(_) => return None,
        None => s,
    };
    Ipv6Addr::from_str(addr).ok()
}

fn check_bracketed_host(host: &str) -> Result<(), String> {
    if let Some(rest) = host.strip_prefix('v') {
        if let Some((ver, body)) = rest.split_once('.')
            && !ver.is_empty()
            && ver.bytes().all(|b| b.is_ascii_hexdigit())
            && !body.is_empty()
        {
            return Ok(());
        }
        return Err("ValueError: IPvFuture address is invalid".to_string());
    }
    if parse_ipv6_with_scope(host).is_some() {
        return Ok(());
    }
    if Ipv4Addr::from_str(host).is_ok() {
        return Err("ValueError: An IPv4 address cannot be in brackets".to_string());
    }
    Err("ValueError: Invalid IPv6 URL".to_string())
}

fn urlparse_hostname(raw: &str) -> Result<Option<String>, String> {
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
    if let Some(colon) = url.find(':')
        && colon > 0
        && url.as_bytes()[0].is_ascii_alphabetic()
        && url.as_bytes()[..colon]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        url = &url[colon + 1..];
    }
    let Some(after_slashes) = url.strip_prefix("//") else {
        return Ok(None);
    };
    let netloc_end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    let netloc = &after_slashes[..netloc_end];
    let has_open = netloc.contains('[');
    let has_close = netloc.contains(']');
    if has_open != has_close {
        return Err("ValueError: Invalid IPv6 URL".to_string());
    }
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, right)| right);
    let host = if let Some((before, bracketed)) = host_port.split_once('[') {
        if !before.is_empty() {
            return Err("ValueError: Invalid IPv6 URL".to_string());
        }
        let Some((h, port)) = bracketed.split_once(']') else {
            return Err("ValueError: Invalid IPv6 URL".to_string());
        };
        if !port.is_empty() && !port.starts_with(':') {
            return Err("ValueError: Invalid IPv6 URL".to_string());
        }
        check_bracketed_host(h)?;
        h
    } else {
        let h = host_port.split_once(':').map_or(host_port, |(h, _)| h);
        if has_open {
            check_bracketed_host(h)?;
        }
        h
    };
    if host.is_empty() {
        return Ok(None);
    }
    Ok(Some(match host.split_once('%') {
        Some((addr, zone)) => format!("{}%{zone}", addr.to_lowercase()),
        None => host.to_lowercase(),
    }))
}

/// Port of `probe_host_for_bind_host` (`src/qwenpaw/utils/http.py:19`).
pub fn probe_host_for_bind_host(host: String) -> Result<String, String> {
    let normalized = host
        .trim_matches(is_py_space)
        .trim_matches(|c| c == '[' || c == ']');
    let out = match normalized {
        "" | "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        other => other,
    };
    Ok(out.to_string())
}

/// Port of `is_loopback_host` (`src/qwenpaw/utils/http.py:33`).
pub fn is_loopback_host(host: String) -> Result<bool, String> {
    let lowered = host
        .trim_matches(is_py_space)
        .trim_matches(|c| c == '[' || c == ']')
        .to_lowercase();
    let normalized = lowered.trim_end_matches('.');
    if normalized == "localhost" {
        return Ok(true);
    }
    if let Ok(v4) = Ipv4Addr::from_str(normalized) {
        return Ok(v4.is_loopback());
    }
    if let Some(v6) = parse_ipv6_with_scope(normalized) {
        return Ok(v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
    }
    Ok(false)
}

/// Port of `is_loopback_url` (`src/qwenpaw/utils/http.py:44`).
pub fn is_loopback_url(url: String) -> Result<bool, String> {
    let host = urlparse_hostname(&url)?.unwrap_or_default();
    is_loopback_host(host)
}

/// Port of `trust_env_for_url` (`src/qwenpaw/utils/http.py:49`).
pub fn trust_env_for_url(url: String) -> Result<bool, String> {
    Ok(!is_loopback_url(url)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_and_loopback_basics() {
        assert_eq!(
            probe_host_for_bind_host("0.0.0.0".into()).ok().as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            probe_host_for_bind_host("[::]".into()).ok().as_deref(),
            Some("::1")
        );
        assert_eq!(is_loopback_host("LOCALHOST.".into()), Ok(true));
        assert_eq!(is_loopback_host("[::1]".into()), Ok(true));
        assert_eq!(is_loopback_url("http://[::1]:8088/api".into()), Ok(true));
        assert_eq!(trust_env_for_url("https://example.com".into()), Ok(true));
        assert!(is_loopback_url("http://[invalid".into()).is_err());
    }
}
