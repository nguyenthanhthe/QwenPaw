//! The Rust port of `src/qwenpaw/utils/sqlite_uri.py`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

fn quote_uri_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let safe =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Port of `sqlite_uri` (`src/qwenpaw/utils/sqlite_uri.py:22`).
pub fn sqlite_uri(path: PathBuf, mode: String) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(format!(
            "ValueError: sqlite_uri() needs an absolute path, got {:?}.",
            path.display()
        ));
    }
    #[cfg(unix)]
    let raw_bytes: &[u8] = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let owned = path.to_string_lossy().replace('\\', "/");
    #[cfg(not(unix))]
    let raw_bytes: &[u8] = owned.as_bytes();

    Ok(format!("file://{}?mode={mode}", quote_uri_bytes(raw_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_absolute_and_rejects_relative() {
        assert_eq!(
            sqlite_uri(PathBuf::from("/tmp/history ?#%.db"), "rw".into()),
            Ok("file:///tmp/history%20%3F%23%25.db?mode=rw".into())
        );
        assert!(sqlite_uri(PathBuf::from("relative.db"), "ro".into()).is_err());
    }
}
