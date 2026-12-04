//! Channel key, source digest, Python ABI, and platform tag validation.
//!
//! Mirrors `src/qwenpaw/channel_protocol/identifiers.py` and reuses the exact
//! validation logic verified by the `channel-identifiers-rs` unit gate.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Product platform aliases rejected as PEP 425 platform tags.
pub const PLATFORM_ALIASES: &[&str] = &["windows", "darwin", "macos", "x86_64"];

/// Segment of a structured validation path (`str | int` in Python).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PathPart {
    Str(String),
    Int(i64),
}

impl fmt::Display for PathPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str(s) => f.write_str(s),
            Self::Int(i) => write!(f, "{i}"),
        }
    }
}

/// Invalid descriptor or pure channel-protocol value model.
///
/// Mirrors `qwenpaw.channel_protocol.errors.DescriptorValidationError`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct DescriptorValidationError {
    pub message: String,
    pub path: Vec<PathPart>,
}

impl DescriptorValidationError {
    pub const CODE: &'static str = "descriptor_invalid";

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            path: Vec::new(),
        }
    }

    pub fn with_path(message: impl Into<String>, path: Vec<PathPart>) -> Self {
        Self {
            message: message.into(),
            path,
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// Invalid Channel artifact, lock, or release manifest.
///
/// Mirrors `qwenpaw.channel_protocol.errors.ArtifactValidationError`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ArtifactValidationError {
    pub message: String,
    pub path: Vec<PathPart>,
}

impl ArtifactValidationError {
    pub const CODE: &'static str = "artifact_invalid";

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            path: Vec::new(),
        }
    }

    pub fn with_path(message: impl Into<String>, path: Vec<PathPart>) -> Self {
        Self {
            message: message.into(),
            path,
        }
    }

    pub fn code(&self) -> &'static str {
        Self::CODE
    }
}

#[inline]
fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

#[inline]
fn is_abi_char(b: u8) -> bool {
    is_lower_alnum(b) || b == b'_'
}

#[inline]
fn is_channel_mid_char(b: u8) -> bool {
    is_lower_alnum(b) || b == b'_' || b == b'-'
}

/// Validate a canonical v1 builtin or isolated Channel key.
///
/// Pattern: `^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$`
pub fn validate_channel_key(value: &str) -> Result<String, DescriptorValidationError> {
    let bytes = value.as_bytes();
    let valid = match bytes {
        [] => false,
        [only] => is_lower_alnum(*only),
        [first, mid @ .., last] => {
            bytes.len() <= 64
                && is_lower_alnum(*first)
                && is_lower_alnum(*last)
                && mid.iter().all(|&b| is_channel_mid_char(b))
        }
    };
    if !valid {
        return Err(DescriptorValidationError::new(
            "Channel key is not canonical",
        ));
    }
    Ok(value.to_string())
}

/// Validate a complete lowercase SHA-256 hexadecimal digest.
///
/// Pattern: `^[0-9a-f]{64}$`
pub fn validate_digest(value: &str, name: &str) -> Result<String, DescriptorValidationError> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == 64
        && bytes
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(DescriptorValidationError::new(format!(
            "{name} must be 64 lowercase hex characters"
        )));
    }
    Ok(value.to_string())
}

/// Validate a digest using the default field name `"digest"`.
pub fn validate_digest_default(value: &str) -> Result<String, DescriptorValidationError> {
    validate_digest(value, "digest")
}

/// Validate the canonical interpreter-ABI pair.
///
/// Pattern: `^[a-z0-9_]+-[a-z0-9_]+$`
pub fn validate_python_abi(value: &str) -> Result<String, DescriptorValidationError> {
    let valid = value.split_once('-').is_some_and(|(interp, abi)| {
        !interp.is_empty()
            && !abi.is_empty()
            && interp.bytes().all(is_abi_char)
            && abi.bytes().all(is_abi_char)
    });
    if !valid {
        return Err(DescriptorValidationError::new(
            "Python ABI is not canonical",
        ));
    }
    Ok(value.to_string())
}

/// Validate PEP 425 platform tag syntax and release-target registry membership.
///
/// Pattern: `^[a-z0-9]+(?:_[a-z0-9]+)*$`
pub fn validate_platform_tag<S: AsRef<str>>(
    value: &str,
    allowed_platform_tags: &[S],
) -> Result<String, DescriptorValidationError> {
    let syntax_ok = !value.is_empty()
        && value
            .split('_')
            .all(|part| !part.is_empty() && part.bytes().all(is_lower_alnum));
    if !syntax_ok {
        return Err(DescriptorValidationError::new(
            "Platform tag is not canonical",
        ));
    }
    if PLATFORM_ALIASES.contains(&value) {
        return Err(DescriptorValidationError::new(
            "Product platform aliases are not PEP 425 tags",
        ));
    }
    if !allowed_platform_tags
        .iter()
        .any(|tag| tag.as_ref() == value)
    {
        return Err(DescriptorValidationError::new(
            "Platform tag is not in the release registry",
        ));
    }
    Ok(value.to_string())
}
