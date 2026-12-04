//! HTTP bind-host probing and loopback URL classification.
//!
//! Mirrors `src/qwenpaw/utils/http.py` (consistent with `http-utils-rs`).

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};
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
    if parse_ipv6_with_scope(host).is_some() {
        return Ok(());
    }
    if Ipv4Addr::from_str(host).is_ok() {
        return Err(QwenPawError::Validation(
            "An IPv4 address cannot be in brackets".to_string(),
        ));
    }
    Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()))
}

fn urlparse_hostname(raw: &str) -> Result<Option<String>> {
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
    if let Some(colon) = url.find(':') {
        if colon > 0
            && url.as_bytes()[0].is_ascii_alphabetic()
            && url.as_bytes()[..colon]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            url = &url[colon + 1..];
        }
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
        return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
    }
    let host_port = netloc.rsplit_once('@').map_or(netloc, |(_, right)| right);
    let host = if let Some((before, bracketed)) = host_port.split_once('[') {
        if !before.is_empty() {
            return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
        }
        let Some((h, port)) = bracketed.split_once(']') else {
            return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
        };
        if !port.is_empty() && !port.starts_with(':') {
            return Err(QwenPawError::Validation("Invalid IPv6 URL".to_string()));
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

/// Map a wildcard bind address (`""`, `"0.0.0.0"`, `"::"`) to its family-matched
/// loopback connect target (`"127.0.0.1"` / `"::1"`).
pub fn probe_host_for_bind_host(host: &str) -> String {
    let normalized = host
        .trim_matches(is_py_space)
        .trim_matches(|c| c == '[' || c == ']');
    match normalized {
        "" | "0.0.0.0" => "127.0.0.1".to_string(),
        "::" => "::1".to_string(),
        other => other.to_string(),
    }
}

/// Return `true` when `host` is `localhost` or a loopback IPv4/IPv6 address.
pub fn is_loopback_host(host: &str) -> bool {
    let lowered = host
        .trim_matches(is_py_space)
        .trim_matches(|c| c == '[' || c == ']')
        .to_lowercase();
    let normalized = lowered.trim_end_matches('.');
    if normalized == "localhost" {
        return true;
    }
    if let Ok(v4) = Ipv4Addr::from_str(normalized) {
        return v4.is_loopback();
    }
    if let Some(v6) = parse_ipv6_with_scope(normalized) {
        return v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback());
    }
    false
}

/// Return `true` when `url` targets `localhost` or a loopback IP address.
pub fn is_loopback_url(url: &str) -> Result<bool> {
    let host = urlparse_hostname(url)?.unwrap_or_default();
    Ok(is_loopback_host(&host))
}

/// Return whether HTTP clients should trust proxy/cert environment variables for `url`.
pub fn trust_env_for_url(url: &str) -> Result<bool> {
    Ok(!is_loopback_url(url)?)
}
