//! The Rust port of `src/qwenpaw/channel_protocol/identifiers.py`.

#![forbid(unsafe_code)]

const DESCRIPTOR_VALIDATION_ERROR: &str =
    "qwenpaw.channel_protocol.errors.DescriptorValidationError";

const PLATFORM_ALIASES: &[&str] = &["windows", "darwin", "macos", "x86_64"];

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

#[inline]
fn validation_err(message: &str) -> String {
    format!("{DESCRIPTOR_VALIDATION_ERROR}: {message}")
}

/// Port of `validate_channel_key` (`src/qwenpaw/channel_protocol/identifiers.py:23`).
pub fn validate_channel_key(value: String) -> Result<String, String> {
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
        return Err(validation_err("Channel key is not canonical"));
    }
    Ok(value)
}

/// Port of `validate_digest` (`src/qwenpaw/channel_protocol/identifiers.py:30`).
///
/// `name` defaults to `"digest"` in the source.
pub fn validate_digest(value: String, name: String) -> Result<String, String> {
    let bytes = value.as_bytes();
    let valid = bytes.len() == 64
        && bytes
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(validation_err(&format!(
            "{name} must be 64 lowercase hex characters"
        )));
    }
    Ok(value)
}

/// Port of `validate_python_abi` (`src/qwenpaw/channel_protocol/identifiers.py:37`).
pub fn validate_python_abi(value: String) -> Result<String, String> {
    let valid = value.split_once('-').is_some_and(|(interp, abi)| {
        !interp.is_empty()
            && !abi.is_empty()
            && interp.bytes().all(is_abi_char)
            && abi.bytes().all(is_abi_char)
    });
    if !valid {
        return Err(validation_err("Python ABI is not canonical"));
    }
    Ok(value)
}

/// Port of `validate_platform_tag` (`src/qwenpaw/channel_protocol/identifiers.py:52`).
pub fn validate_platform_tag(
    value: String,
    allowed_platform_tags: Vec<String>,
) -> Result<String, String> {
    let syntax_ok = !value.is_empty()
        && value
            .split('_')
            .all(|part| !part.is_empty() && part.bytes().all(is_lower_alnum));
    if !syntax_ok {
        return Err(validation_err("Platform tag is not canonical"));
    }
    if PLATFORM_ALIASES.contains(&value.as_str()) {
        return Err(validation_err(
            "Product platform aliases are not PEP 425 tags",
        ));
    }
    if !allowed_platform_tags.iter().any(|tag| tag == &value) {
        return Err(validation_err(
            "Platform tag is not in the release registry",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_key_validation() {
        assert_eq!(validate_channel_key("a".into()).as_deref(), Ok("a"));
        assert_eq!(
            validate_channel_key("my-chan_01".into()).as_deref(),
            Ok("my-chan_01")
        );
        let max_key = format!("a{}z", "b".repeat(62));
        assert_eq!(
            validate_channel_key(max_key.clone()).as_deref(),
            Ok(max_key.as_str())
        );
        assert!(validate_channel_key(String::new()).is_err());
        assert!(validate_channel_key("-bad".into()).is_err());
        assert!(validate_channel_key("bad_".into()).is_err());
        assert!(validate_channel_key("A".into()).is_err());
        assert!(validate_channel_key("a".repeat(65)).is_err());
    }

    #[test]
    fn digest_validation() {
        let good = "0123456789abcdef".repeat(4);
        assert_eq!(
            validate_digest(good.clone(), "digest".into()).as_deref(),
            Ok(good.as_str())
        );
        let err = validate_digest("short".into(), "sha256".into()).unwrap_err();
        assert!(err.ends_with("sha256 must be 64 lowercase hex characters"));
        assert!(validate_digest("A".repeat(64), "digest".into()).is_err());
    }

    #[test]
    fn python_abi_validation() {
        assert_eq!(
            validate_python_abi("cp312-cp312".into()).as_deref(),
            Ok("cp312-cp312")
        );
        assert!(validate_python_abi("cp312".into()).is_err());
        assert!(validate_python_abi("cp312-cp312-extra".into()).is_err());
        assert!(validate_python_abi("-abi".into()).is_err());
    }

    #[test]
    fn platform_tag_validation() {
        let allowed = vec![
            "macosx_11_0_arm64".into(),
            "manylinux_2_28_x86_64".into(),
            "win_amd64".into(),
            "windows".into(),
        ];
        assert_eq!(
            validate_platform_tag("win_amd64".into(), allowed.clone()).as_deref(),
            Ok("win_amd64")
        );
        assert!(
            validate_platform_tag("windows".into(), allowed.clone())
                .unwrap_err()
                .contains("aliases")
        );
        assert!(
            validate_platform_tag("win__amd64".into(), allowed.clone())
                .unwrap_err()
                .contains("not canonical")
        );
        assert!(
            validate_platform_tag("linux_x86_64".into(), allowed)
                .unwrap_err()
                .contains("release registry")
        );
    }
}
