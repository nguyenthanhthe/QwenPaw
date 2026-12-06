//! SQLite URI builder shared across recall, transcript, and backup modules.
//!
//! Mirrors `src/qwenpaw/utils/sqlite_uri.py`.

#![forbid(unsafe_code)]

use qwenpaw_types::{QwenPawError, Result};
use std::path::Path;

const VERBATIM_PREFIX: &str = r"\\?\";
const UNC_VERBATIM_PREFIX: &str = r"\\?\UNC\";

/// Open mode accepted by SQLite URI `mode=` query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqliteOpenMode {
    Ro,
    Rw,
    Rwc,
}

impl SqliteOpenMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::Rw => "rw",
            Self::Rwc => "rwc",
        }
    }
}

fn strip_windows_extended_prefix(value: &str) -> String {
    if value
        .as_bytes()
        .get(..UNC_VERBATIM_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(UNC_VERBATIM_PREFIX.as_bytes()))
    {
        return format!(r"\\{}", &value[UNC_VERBATIM_PREFIX.len()..]);
    }
    if let Some(rest) = value.strip_prefix(VERBATIM_PREFIX) {
        return rest.to_string();
    }
    value.to_string()
}

fn is_windows_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    // UNC path: \\server\share or //server/share
    if bytes.len() >= 2
        && (bytes[0] == b'\\' || bytes[0] == b'/')
        && (bytes[1] == b'\\' || bytes[1] == b'/')
    {
        let rest = &path[2..];
        let mut parts = rest.split(['\\', '/']).filter(|s| !s.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    // Drive absolute path: C:\... or C:/...
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Percent-encode raw bytes matching Python `urllib.parse.quote_from_bytes(b, safe='/:')`.
fn quote_bytes_uri_path(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let is_safe =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if is_safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Encode an absolute POSIX, Windows drive, or UNC path string as a SQLite `file://` URI.
pub fn sqlite_uri_from_str(
    raw_path: &str,
    windows_semantics: bool,
    mode: SqliteOpenMode,
) -> Result<String> {
    let filename = if windows_semantics {
        let normalized = raw_path.replace('/', "\\");
        let stripped = strip_windows_extended_prefix(&normalized);
        if !is_windows_absolute(&stripped) {
            return Err(QwenPawError::Validation(format!(
                "sqlite_uri() needs an absolute path, got {raw_path:?}."
            )));
        }
        let posix = stripped.replace('\\', "/");
        if posix.starts_with('/') {
            posix
        } else {
            format!("/{posix}")
        }
    } else {
        if !raw_path.starts_with('/') {
            return Err(QwenPawError::Validation(format!(
                "sqlite_uri() needs an absolute path, got {raw_path:?}."
            )));
        }
        raw_path.to_string()
    };

    let encoded = quote_bytes_uri_path(filename.as_bytes());
    Ok(format!("file://{encoded}?mode={}", mode.as_str()))
}

/// Encode an absolute local filesystem [`Path`] as a SQLite `file://` URI.
pub fn sqlite_uri(path: &Path, mode: SqliteOpenMode) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if !path.is_absolute() {
            return Err(QwenPawError::Validation(format!(
                "sqlite_uri() needs an absolute path, got {:?}.",
                path.display()
            )));
        }
        let encoded = quote_bytes_uri_path(path.as_os_str().as_bytes());
        Ok(format!("file://{encoded}?mode={}", mode.as_str()))
    }
    #[cfg(not(unix))]
    {
        let text = path.to_string_lossy();
        sqlite_uri_from_str(&text, true, mode)
    }
}
