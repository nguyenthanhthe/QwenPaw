//! Atomic JSON/file persistence and cross-process file locking helpers.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use qwenpaw_types::{QwenPawError, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

/// Acquire an exclusive advisory lock on a sidecar `.lock` file adjacent to `target`
/// and run `f` while holding it.
pub fn with_file_lock<T, F>(target: &Path, f: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let lock_path = sidecar_lock_path(target);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock_exclusive()?;
    let result = f();
    let _ = lock_file.unlock();
    result
}

/// Build the sidecar lock path `<parent>/.<filename>.lock`.
pub fn sidecar_lock_path(target: &Path) -> PathBuf {
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("qwenpaw");
    let lock_name = format!(".{fname}.lock");
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(lock_name),
        _ => PathBuf::from(lock_name),
    }
}

/// Atomically write raw bytes to `path` via a unique sibling temporary file + `sync_all` + rename.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("storage");
    let tmp_name = format!(".{fname}.{}.tmp", Uuid::new_v4().simple());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }

    if let Err(err) = rename_with_retry(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(QwenPawError::Io(err));
    }
    Ok(())
}

/// Rename `src` to `dst`, retrying briefly on Windows sharing/access violations (`5` / `32`).
pub fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const RETRY_DELAYS_MS: &[u64] = &[10, 25, 50, 100, 200];
        for delay_ms in RETRY_DELAYS_MS {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32)) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(*delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
        fs::rename(src, dst)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

/// Serialize `value` as pretty-printed UTF-8 JSON and atomically replace `path`.
pub fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_bytes_atomic(path, &bytes)
}

/// Read JSON from `path`, returning `T::default()` if the file does not exist or is empty.
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str(&raw).map_err(QwenPawError::from)
}

/// Ensure a relative path contains no `..`, root dir, or prefix components.
pub fn ensure_safe_relative_path(rel: &Path) -> Result<PathBuf> {
    use std::path::Component;

    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(QwenPawError::Validation(format!(
                    "unsafe relative path: {}",
                    rel.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(QwenPawError::Validation(
            "relative path must not be empty".to_string(),
        ));
    }
    Ok(clean)
}
